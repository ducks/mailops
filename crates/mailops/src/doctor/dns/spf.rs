//! Follow a possible non-matching path, never fabricate a sender IP.
//! Include consumes the child's lookup budget but only matches a child Pass.
use super::*;
pub(super) fn is_record(v: &str) -> bool {
    v.split_ascii_whitespace()
        .next()
        .is_some_and(|t| t.eq_ignore_ascii_case("v=spf1"))
}

use mailrs_spf::{Mechanism as M, Qualifier as Q, Record};

#[derive(Default)]
struct Walk {
    terms: u8,
    voids: u8,
    conditional: bool,
    stack: BTreeSet<String>,
}
impl Walk {
    fn term(&mut self) -> Query<()> {
        self.terms += 1;
        if self.terms > 10 {
            return Err((
                if self.conditional { Warn } else { Fail },
                "SPF path exceeds ten DNS terms".into(),
            ));
        }
        Ok(())
    }
}
fn target(s: &str) -> Query<&str> {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.contains('%') {
        return Err((Unknown, "SPF macro needs sender context".into()));
    }
    if !valid_name(s) {
        return Err(bad("Malformed SPF domain"));
    }
    Ok(s)
}

pub(super) async fn inspect(r: &impl Resolver, d: &str, required: bool) -> Query<Verdict> {
    let mut w = Walk::default();
    let (_, open) = walk(&mut w, r, d, required).await?;
    if w.voids > 2 {
        return Ok((
            Warn,
            format!("SPF path contains {} empty DNS results", w.voids),
        ));
    }
    Ok((
        if open { Warn } else { Pass },
        format!(
            "SPF static path uses {} DNS terms{}",
            w.terms,
            if open {
                ", permissive catch-all or network"
            } else {
                ""
            }
        ),
    ))
}

// Reachability on the path that falls through conditional mechanisms.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Matches {
    Always,
    Never,
    Maybe,
}
use Matches::*;

fn validate(record: &Record) -> Query<()> {
    for m in &record.mechanisms {
        let host = match m {
            M::Ip4 { prefix, .. } if *prefix > 32 => return Err(bad("Invalid SPF IPv4 prefix")),
            M::Ip6 { prefix, .. } if *prefix > 128 => return Err(bad("Invalid SPF IPv6 prefix")),
            M::A {
                domain,
                ip4_prefix,
                ip6_prefix,
                ..
            }
            | M::Mx {
                domain,
                ip4_prefix,
                ip6_prefix,
                ..
            } => {
                if *ip4_prefix > 32 || *ip6_prefix > 128 {
                    return Err(bad("Invalid SPF address prefix"));
                }
                domain.as_deref()
            }
            M::Include { domain, .. } | M::Exists { domain, .. } => Some(domain.as_str()),
            _ => None,
        };
        if let Some(domain) = host
            && !domain.contains('%')
        {
            target(domain)?;
        }
    }
    if let Some(domain) = &record.redirect
        && !domain.contains('%')
    {
        target(domain)?;
    }
    Ok(())
}
async fn addresses(r: &impl Resolver, host: &str) -> Query<bool> {
    let a = r.lookup(host, "A").await?;
    let v6 = r.lookup(host, "AAAA").await?;
    Ok(!a.is_empty() || !v6.is_empty())
}
// Return Pass reachability and any broad grant, not a fabricated SPF result.
async fn walk(w: &mut Walk, r: &impl Resolver, d: &str, required: bool) -> Query<(Matches, bool)> {
    if !w.stack.insert(d.to_owned()) {
        return Err(bad("Recursive SPF include or redirect"));
    }
    let txt = r.lookup(d, "TXT").await?;
    let mut records = txt.iter().filter(|v| is_record(v));
    let Some(text) = records.next() else {
        return Err(absent(
            required,
            if w.stack.len() > 1 {
                "SPF dependency missing"
            } else {
                "SPF record missing"
            },
        ));
    };
    if records.next().is_some() {
        return Err(bad("Multiple SPF records"));
    }
    let text = text.to_ascii_lowercase();
    if !text.is_ascii() || !text.starts_with("v=spf1") || text.chars().any(char::is_control) {
        return Err(bad("Malformed SPF record"));
    }
    let mut exp = false;
    for t in text.split_ascii_whitespace().skip(1) {
        let body = t.trim_start_matches(['+', '-', '~', '?']);
        if body == "ptr" || body.starts_with("ptr:") {
            return Err((Unknown, "SPF ptr needs sender context".into()));
        }
        if let Some((key, value)) = t.split_once('=')
            && !key.contains(':')
            && (!key.starts_with(|c: char| c.is_ascii_alphabetic())
                || !key
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
                || value.is_empty()
                || key == "exp" && std::mem::replace(&mut exp, true))
        {
            return Err(bad("Malformed SPF modifier"));
        }
    }
    let record = Record::parse(&text).map_err(|_| bad("Malformed SPF record"))?;
    validate(&record)?;
    let mut broad = false;
    let mut can_pass = false;
    let mut can_deny = false;
    for m in record.mechanisms {
        let grant = m.qualifier() == Q::Pass;
        let how = match m {
            M::All { .. } => {
                broad |= grant;
                Always
            }
            M::Ip4 { prefix, .. } | M::Ip6 { prefix, .. } => {
                broad |= grant && prefix == 0;
                Maybe
            }
            M::Include { domain, .. } => {
                w.term()?;
                let previous = w.conditional;
                let (how, open) = Box::pin(walk(w, r, target(&domain)?, true)).await?;
                w.conditional = previous;
                broad |= grant && open;
                how
            }
            M::A { domain, .. } => {
                w.term()?;
                if addresses(r, target(domain.as_deref().unwrap_or(d))?).await? {
                    Maybe
                } else {
                    w.voids += 1;
                    Never
                }
            }
            M::Mx { domain, .. } => {
                w.term()?;
                let hosts = r
                    .lookup(target(domain.as_deref().unwrap_or(d))?, "MX")
                    .await?;
                if hosts.len() > 10 {
                    return Err(bad("SPF mx exceeds ten exchanges"));
                }
                let mut possible = false;
                for h in hosts {
                    if h == "0 ." {
                        continue;
                    }
                    let (_, host) = mx(&h).ok_or_else(|| bad("Malformed SPF MX destination"))?;
                    possible |= addresses(r, &host).await?;
                }
                if possible {
                    Maybe
                } else {
                    w.voids += 1;
                    Never
                }
            }
            M::Exists { domain, .. } => {
                w.term()?;
                if r.lookup(target(&domain)?, "A").await?.is_empty() {
                    w.voids += 1;
                    Never
                } else {
                    broad |= grant;
                    Always
                }
            }
        };
        if how == Never {
            continue;
        }
        can_pass |= grant;
        can_deny |= !grant;
        if how == Always {
            w.stack.remove(d);
            return Ok((reach(can_pass, can_deny), broad));
        }
        w.conditional = true;
    }
    if let Some(next) = record.redirect {
        w.term()?;
        let (pass, open) = Box::pin(walk(w, r, target(&next)?, true)).await?;
        can_pass |= pass != Never;
        can_deny |= pass != Always;
        broad |= open;
    } else {
        can_deny = true;
    }
    w.stack.remove(d);
    Ok((reach(can_pass, can_deny), broad))
}
fn reach(pass: bool, deny: bool) -> Matches {
    match (pass, deny) {
        (false, _) => Never,
        (true, false) => Always,
        _ => Maybe,
    }
}
