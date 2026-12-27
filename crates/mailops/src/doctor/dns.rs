//! DNS evidence, never a message authentication verdict.
use super::*;
use std::collections::BTreeSet;
mod policy;
mod spf;
type Verdict = (Status, String);
type Query<T> = std::result::Result<T, Verdict>;
#[derive(Debug)]
pub(super) struct Answer {
    values: Vec<String>,
    // Flattened resolvers cannot attest to a direct publication.
    path: Option<Vec<String>>,
}
pub(super) trait Resolver {
    async fn selector(&self, name: &str) -> Query<Answer> {
        Ok(Answer {
            values: self.lookup(name, "TXT").await?,
            path: None,
        })
    }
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
    async fn selector(&self, name: &str) -> Query<Answer> {
        let answer = self.inner.selector(name).await.inspect_err(|_| {
            self.records.replace(None);
        })?;
        if let Some(records) = self.records.borrow_mut().as_mut() {
            records.insert((name.to_ascii_lowercase(), normalized(&answer.values)));
        }
        Ok(answer)
    }
    async fn lookup(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        let answers = self.inner.lookup(name, kind).await.inspect_err(|_| {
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
fn normalized(values: &[String]) -> Vec<String> {
    let mut values = values.to_vec();
    values.sort();
    values.dedup();
    values
}
pub(super) struct Dig;
fn unavailable() -> Verdict {
    (Unknown, "DNS response unavailable or incomplete".into())
}

impl Resolver for Dig {
    async fn selector(&self, name: &str) -> Query<Answer> {
        let body = response(name, "TXT").await?;
        selector_answer(&body, name)
    }
    async fn lookup(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        query(name, kind, false).await
    }
    async fn mx_address(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        query(name, kind, true).await
    }
}
async fn query(name: &str, kind: &str, exchange: bool) -> Query<Vec<String>> {
    answers(&response(name, kind).await?, name, kind, exchange)
}
async fn response(name: &str, kind: &str) -> Query<String> {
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
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}
fn valid_name(s: &str) -> bool {
    mailops_core::domain(&s.replace('_', "x"))
}

fn selector_answer(body: &str, name: &str) -> Query<Answer> {
    resolve(body, name, "TXT", false, true)
}

fn canonical(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

fn answers(body: &str, name: &str, kind: &str, exchange: bool) -> Query<Vec<String>> {
    Ok(resolve(body, name, kind, exchange, false)?.values)
}

fn check_section(body: &str, rows: usize, negative: bool) -> Query<()> {
    let mut counted = false;
    // +noall +comments +answer omits authority data. Reject truncated
    // output even when the process itself exited successfully.
    for line in body.lines() {
        if let Some(flags) = line.strip_prefix(";; flags:")
            && flags
                .split(';')
                .next()
                .unwrap()
                .split_whitespace()
                .any(|v| v == "tc")
        {
            return Err(unavailable());
        }
        if let Some((_, count)) = line
            .strip_prefix(";;")
            .and_then(|l| l.split_once("ANSWER:"))
        {
            if count.split(',').next().unwrap().trim().parse::<usize>() != Ok(rows) {
                return Err(unavailable());
            }
            counted = true;
        }
    }
    if !negative && rows == 0 && !counted {
        return Err(unavailable());
    }
    Ok(())
}

fn txt(data: &str, selector: bool) -> Query<String> {
    if !data.starts_with('"') || !data.ends_with('"') || data.contains('\\') {
        return Err(unavailable());
    }
    if !selector {
        return Ok(data.trim_matches('"').replace("\" \"", ""));
    }
    let mut value = String::new();
    let inner = data.get(1..data.len() - 1).ok_or_else(unavailable)?;
    for chunk in inner.split("\" \"") {
        if chunk.contains('"') {
            return Err(unavailable());
        }
        value.push_str(chunk);
    }
    Ok(value)
}

fn resolve(body: &str, name: &str, kind: &str, exchange: bool, selector: bool) -> Query<Answer> {
    let mut path = vec![];
    let header = body
        .lines()
        .find(|l| l.starts_with(";;") && l.contains("status:"))
        .ok_or_else(unavailable)?;
    if !header.contains("status: NOERROR,") && !header.contains("status: NXDOMAIN,") {
        return Err(unavailable());
    }
    let negative = header.contains("status: NXDOMAIN,");
    let mut owner = if selector {
        canonical(name).to_ascii_lowercase()
    } else {
        format!("{name}.")
    };
    let mut seen = BTreeSet::new();
    let records: Vec<_> = body
        .lines()
        .filter(|s| !s.starts_with(';'))
        .map(|l| l.split_ascii_whitespace().collect::<Vec<_>>())
        .filter(|v| !v.is_empty())
        .collect();
    if selector {
        check_section(body, records.len(), negative)?;
    }
    for _ in 0..10 {
        if !seen.insert(owner.clone()) {
            return Err(unavailable());
        }
        let mut values = vec![];
        let mut alias = None;
        for row in records.iter().filter(|r| {
            let name = if selector { canonical(r[0]) } else { r[0] };
            name.eq_ignore_ascii_case(&owner)
        }) {
            if row.len() < 5 || row[2] != "IN" || selector && row[1].parse::<u32>().is_err() {
                if selector {
                    return Err(unavailable());
                }
                continue;
            }
            if row[3] == "CNAME" && kind != "CNAME" {
                let target = if selector {
                    canonical(row[4]).to_ascii_lowercase()
                } else {
                    row[4].to_owned()
                };
                if selector
                    && (row.len() != 5
                        || !valid_name(&target)
                        || alias.as_ref().is_some_and(|a| a != &target))
                {
                    return Err(unavailable());
                }
                alias = Some(target);
            }
            if row[3] == kind {
                let data = row[4..].join(" ");
                if kind == "TXT" {
                    values.push(txt(&data, selector)?);
                } else {
                    values.push(data.to_ascii_lowercase())
                }
            }
        }
        if let Some(cname) = alias {
            if exchange {
                return Err((Fail, "MX target is a CNAME".into()));
            }
            if selector {
                if !values.is_empty() {
                    return Err(unavailable());
                }
                path.push(cname.clone());
            }
            owner = cname;
        } else {
            if selector
                && (negative && !values.is_empty()
                    || !negative && values.is_empty() && !records.is_empty())
            {
                // A NOERROR alias without terminal data could be a partial chain.
                return Err(unavailable());
            }
            return Ok(Answer {
                values,
                path: selector.then_some(path),
            });
        }
    }
    Err(unavailable())
}

pub(super) async fn inspect(
    resolver: &impl Resolver,
    d: &str,
    c: Check,
    s: &DomainHealth,
    selectors: &mut history::dkim::Samples,
) -> Verdict {
    let result = match c.id {
        "dns.mx" => exchange(resolver, d, s).await,
        "dns.spf" => spf::inspect(resolver, d, s.policy.require_spf == Some(true)).await,
        "dns.dmarc" => policy::dmarc(resolver, d, s.policy.require_dmarc == Some(true)).await,
        "dns.dkim" => policy::dkim(resolver, d, s, selectors).await,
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
