//! DNS evidence, never a message authentication verdict.
use super::*;
use std::collections::BTreeSet;
mod policy;
mod spf;
type Verdict = (Status, String);
type Query<T> = std::result::Result<T, Verdict>;
pub(super) trait Resolver {
    async fn lookup(&self, name: &str, kind: &str) -> Query<Vec<String>>;
    async fn mx_address(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        self.lookup(name, kind).await
    }
}
type Records = BTreeSet<(String, Vec<String>)>;
// Capture the records used by the diagnostic without a second DNS request.
pub(super) struct Observed<'a, R> {
    inner: &'a R,
    check: Check,
    records: std::cell::RefCell<Option<Records>>,
}
impl<'a, R> Observed<'a, R> {
    pub(super) fn new(inner: &'a R, check: Check, enabled: bool) -> Self {
        Self {
            inner,
            check,
            records: std::cell::RefCell::new(enabled.then(Default::default)),
        }
    }
    pub(super) fn fingerprint(self) -> Option<String> {
        let records = self.records.into_inner()?;
        (!records.is_empty()).then(|| history::digest(&records))
    }
}
impl<R: Resolver> Resolver for Observed<'_, R> {
    async fn lookup(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        let answers = self.inner.lookup(name, kind).await.inspect_err(|_| {
            // A failing selector can otherwise mask another selector's timeout.
            self.records.replace(None);
        })?;
        if let Some(records) = self.records.borrow_mut().as_mut()
            && (kind == "TXT" || kind == "MX" && self.check.id == MX.id)
        {
            let mut values: Vec<_> = answers
                .iter()
                .filter(|v| match self.check.id {
                    "dns.spf" => spf::is_record(v),
                    "dns.dmarc" => policy::is_dmarc(v),
                    _ => true,
                })
                .cloned()
                .collect();
            values.sort();
            values.dedup();
            records.insert((name.to_ascii_lowercase(), values));
        }
        Ok(answers)
    }
    async fn mx_address(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        self.inner.mx_address(name, kind).await
    }
}
pub(super) struct Dig;
fn unavailable() -> Verdict {
    (Unknown, "DNS response unavailable or incomplete".into())
}

impl Resolver for Dig {
    async fn lookup(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        query(name, kind, false).await
    }
    async fn mx_address(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        query(name, kind, true).await
    }
}
async fn query(name: &str, kind: &str, exchange: bool) -> Query<Vec<String>> {
    if !valid_name(name) {
        return Err((Fail, "Invalid DNS name".into()));
    }
    let result = tokio::process::Command::from(crate::dns::command(name, kind))
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|_| (Unknown, "Cannot run dig".into()))?;
    if !result.status.success() {
        return Err(unavailable());
    }
    answers(
        &String::from_utf8_lossy(&result.stdout),
        name,
        kind,
        exchange,
    )
}
fn valid_name(s: &str) -> bool {
    mailops_core::domain(&s.replace('_', "x"))
}

fn answers(body: &str, name: &str, kind: &str, exchange: bool) -> Query<Vec<String>> {
    let header = body
        .lines()
        .find(|l| l.starts_with(";;") && l.contains("status:"))
        .ok_or_else(unavailable)?;
    if !header.contains("status: NOERROR,") && !header.contains("status: NXDOMAIN,") {
        return Err(unavailable());
    }
    let mut owner = format!("{name}.");
    let records: Vec<_> = body
        .lines()
        .filter(|s| !s.starts_with(';'))
        .map(|l| l.split_ascii_whitespace().collect::<Vec<_>>())
        .filter(|v| v.len() >= 5 && v[2] == "IN")
        .collect();
    for _ in 0..10 {
        let mut values = vec![];
        let mut alias = None;
        for row in records.iter().filter(|r| r[0].eq_ignore_ascii_case(&owner)) {
            if row[3] == "CNAME" && kind != "CNAME" {
                alias = Some(row[4]);
            }
            if row[3] == kind {
                let data = row[4..].join(" ");
                if kind == "TXT" {
                    if !data.starts_with('"') || !data.ends_with('"') || data.contains('\\') {
                        return Err(unavailable());
                    }
                    values.push(data.trim_matches('"').replace("\" \"", ""));
                } else {
                    values.push(data.to_ascii_lowercase())
                }
            }
        }
        if let Some(cname) = alias {
            if exchange {
                return Err((Fail, "MX target is a CNAME".into()));
            }
            owner = cname.into();
        } else {
            return Ok(values);
        }
    }
    Err(unavailable())
}

pub(super) async fn inspect(
    resolver: &impl Resolver,
    d: &str,
    c: Check,
    s: &DomainHealth,
) -> Verdict {
    let result = match c.id {
        "dns.mx" => exchange(resolver, d, s).await,
        "dns.spf" => spf::inspect(resolver, d, s.policy.require_spf == Some(true)).await,
        "dns.dmarc" => policy::dmarc(resolver, d, s.policy.require_dmarc == Some(true)).await,
        "dns.dkim" => policy::dkim(resolver, d, s).await,
        _ => Ok((Skip, "Unsupported DNS check".into())),
    };
    result.unwrap_or_else(|e| e)
}
fn absent(required: bool, msg: &str) -> Verdict {
    (if required { Fail } else { Warn }, msg.into())
}
fn bad(msg: &str) -> Verdict {
    (Fail, msg.into())
}

async fn exchange(r: &impl Resolver, d: &str, s: &DomainHealth) -> Query<Verdict> {
    let records = r.lookup(d, "MX").await?;
    if records.is_empty() {
        return Err(bad("No MX records. Implicit address fallback may apply"));
    }
    if records.len() == 1 && records[0] == "0 ." {
        return Err(bad("Null MX explicitly declines inbound mail"));
    }
    let hosts = records
        .iter()
        .map(|v| mx(v).ok_or_else(|| bad("Invalid or conflicting null MX")))
        .collect::<Query<BTreeSet<_>>>()?;
    if !s.expected_mx.is_empty() && hosts != s.expected_mx.iter().filter_map(|v| mx(v)).collect() {
        return Err(bad("MX exchanges differ from expected_mx"));
    }
    for (_, host) in &hosts {
        let a = r.mx_address(host, "A").await;
        if a.as_ref()
            .is_ok_and(|v| v.iter().any(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()))
        {
            continue;
        }
        let v6 = r.mx_address(host, "AAAA").await?;
        if !v6.iter().any(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok()) {
            a?;
            return Err(bad(&format!("No usable address for MX host {host}")));
        }
    }
    Ok((Pass, format!("{} MX exchanges resolve", hosts.len())))
}
#[cfg(test)]
mod tests;
