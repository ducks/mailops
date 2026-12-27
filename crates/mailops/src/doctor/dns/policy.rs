use super::*;
pub(super) fn is_dmarc(v: &str) -> bool {
    v.split(';')
        .next()
        .is_some_and(|first| first.replace(' ', "").eq_ignore_ascii_case("v=DMARC1"))
}

use base64::{Engine, engine::general_purpose::STANDARD};
use x509_parser::{
    prelude::{FromDer, SubjectPublicKeyInfo},
    public_key::PublicKey,
};

fn tags(text: &str) -> Query<Map<String>> {
    let mut fields = Map::new();
    for pair in text
        .trim()
        .strip_suffix(';')
        .unwrap_or(text.trim())
        .split(';')
    {
        let (name, value) = pair
            .split_once('=')
            .ok_or_else(|| bad("Malformed tag list"))?;
        let name = name.trim();
        if !name.starts_with(|c: char| c.is_ascii_alphabetic())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || fields
                .insert(name.to_ascii_lowercase(), value.trim().into())
                .is_some()
        {
            return Err(bad("Malformed or duplicate policy tag"));
        }
    }
    Ok(fields)
}
fn reporting(value: &str) -> bool {
    value.split(',').all(|v| {
        let Some(address) = v.trim().strip_prefix("mailto:") else {
            return false;
        };
        let (email, limit) = address.split_once('!').unwrap_or((address, "1"));
        mailops_core::email(email)
            && limit
                .strip_suffix(['k', 'm', 'g', 't'])
                .unwrap_or(limit)
                .parse::<u64>()
                .is_ok()
    })
}
pub(super) async fn dmarc(r: &impl Resolver, d: &str, required: bool) -> Query<Verdict> {
    let mut current = d;
    let mut found = None;
    // RFC 9989 tree walk, at most the author and seven suffixes.
    loop {
        let txt = r.lookup(&format!("_dmarc.{current}"), "TXT").await?;
        let mut records = txt.iter().filter(|v| is_dmarc(v));
        if let Some(record) = records.next() {
            if records.next().is_some() {
                return Err(bad("Multiple DMARC records"));
            }
            let fields = tags(&record.to_ascii_lowercase())?;
            let psd = fields.get("psd").map(String::as_str).unwrap_or("u");
            if !matches!(psd, "u" | "y" | "n") {
                return Err(bad("Invalid DMARC psd"));
            }
            let stop = current == d || psd != "u";
            if psd != "y" || found.is_none() {
                found = Some((current, fields))
            }
            if stop {
                break;
            }
        }
        let Some((_, parent)) = current.split_once('.') else {
            break;
        };
        current = parent
            .rsplitn(8, '.')
            .nth(7)
            .map_or(parent, |head| &parent[head.len() + 1..]);
    }
    let Some((owner, t)) = found else {
        return Err(absent(required, "DMARC policy missing"));
    };
    if !t.contains_key("p")
        || ["p", "sp", "np"].iter().any(|&key| {
            t.get(key)
                .is_some_and(|v| !matches!(v.as_str(), "none" | "quarantine" | "reject"))
        })
    {
        return Err(bad("Missing or invalid DMARC policy tag"));
    }
    if ["adkim", "aspf"]
        .iter()
        .any(|&key| t.get(key).is_some_and(|v| !matches!(v.as_str(), "r" | "s")))
    {
        return Err(bad("Invalid DMARC alignment setting"));
    }
    if t.get("t").is_some_and(|v| !matches!(v.as_str(), "y" | "n"))
        || t.get("pct")
            .is_some_and(|s| !matches!(s.parse::<u8>(), Ok(0..=100)))
    {
        return Err(bad("Invalid DMARC policy options"));
    }
    for k in ["rua", "ruf"] {
        if let Some(v) = t.get(k)
            && !reporting(v)
        {
            return Err(bad("Malformed or unsupported DMARC report destination"));
        }
    }
    let policy = if owner == d {
        &t["p"]
    } else {
        t.get("sp").unwrap_or(&t["p"])
    };
    let monitoring = policy == "none" || t.get("t").is_some_and(|s| s == "y");
    let report = if t.contains_key("rua") {
        "aggregate reporting configured"
    } else {
        "no aggregate report destination"
    };
    Ok((
        if monitoring { Warn } else { Pass },
        format!(
            "{} policy {policy} at {owner}, {report}, failure reporting={}, test mode={}",
            if owner == d { "Direct" } else { "Inherited" },
            t.contains_key("ruf"),
            t.get("t").is_some_and(|s| s == "y")
        ),
    ))
}

use history::dkim::{Sample, Samples, Validation};

fn key(txt: &str, sample: &mut Sample) -> Query<Verdict> {
    let t = tags(txt)?;
    if t.get("v")
        .is_some_and(|v| v != "DKIM1" || !txt.trim_start().starts_with('v'))
    {
        return Err(bad("Invalid DKIM version"));
    }
    let Some(raw) = t.get("p") else {
        return Err(bad("Missing public key tag"));
    };
    if raw.is_empty() {
        sample.validation = Validation::Revoked;
        return Err(bad("Revoked DKIM key"));
    }
    let bytes = STANDARD
        .decode(raw.split_ascii_whitespace().collect::<String>())
        .map_err(|_| bad("Invalid key encoding"))?;
    let kind = t.get("k").map_or("rsa", String::as_str);
    let verdict = match kind {
        "ed25519" if bytes.len() == 32 && bytes.iter().any(|b| *b != 0) => {
            Ok((Pass, "Ed25519 key present".into()))
        }
        "rsa" => {
            let error = || bad("Invalid RSA public key");
            let (rest, spki) = SubjectPublicKeyInfo::from_der(&bytes).map_err(|_| error())?;
            let PublicKey::RSA(rsa) = spki.parsed().map_err(|_| error())? else {
                return Err(error());
            };
            if !rest.is_empty()
                || rsa.modulus.is_empty()
                || rsa.modulus[0] & 0x80 != 0
                || rsa.modulus.last().is_none_or(|v| v & 1 == 0)
                || !rsa.try_exponent().is_ok_and(|e| e >= 3 && e % 2 == 1)
            {
                return Err(error());
            }
            let m = rsa.modulus.strip_prefix(&[0]).unwrap_or(rsa.modulus);
            let bits = m.len() * 8 - m[0].leading_zeros() as usize;
            Ok((
                if bits < 1024 {
                    Fail
                } else if bits < 2048 {
                    Warn
                } else {
                    Pass
                },
                format!("RSA {bits} bits"),
            ))
        }
        _ => Err(bad("Invalid or unsupported DKIM key type or size")),
    }?;
    sample.key = Some(history::digest(&(kind, bytes)));
    sample.validation = if verdict.0 == Pass {
        Validation::Valid
    } else {
        Validation::Weak
    };
    Ok(verdict)
}

fn validate(answer: Answer, sample: &mut Sample) -> Verdict {
    if answer.values.is_empty() {
        sample.validation = Validation::Missing;
        return bad("Selector missing");
    }
    sample.record = Some(history::digest(&normalized(&answer.values)));
    if let Some(path) = answer.path {
        sample.path = Some(history::digest(&path));
        sample.target = path.last().cloned();
    }
    if let [txt] = answer.values.as_slice() {
        sample.validation = Validation::Invalid;
        key(txt, sample).unwrap_or_else(|e| e)
    } else {
        sample.validation = Validation::Multiple;
        bad("Multiple DKIM records")
    }
}

pub(super) async fn dkim(
    r: &impl Resolver,
    d: &str,
    s: &DomainHealth,
    samples: &mut Samples,
) -> Query<Verdict> {
    if s.selectors.is_empty() {
        return Ok((
            if s.policy.require_dkim == Some(true) {
                Unknown
            } else {
                Skip
            },
            "No declared selectors. Discovery unavailable".into(),
        ));
    }
    let mut status = Pass;
    let mut summary = vec![];
    // Pre-fill unknowns so cancellation at the shared deadline retains completed samples.
    samples.extend(
        s.selectors
            .iter()
            .map(|sel| (sel.clone(), Sample::default())),
    );
    for (sel, sample) in samples {
        let result = match r.selector(&format!("{sel}._domainkey.{d}")).await {
            Err(e) => e,
            Ok(answer) => validate(answer, sample),
        };
        status = match (status, result.0) {
            (Fail, _) | (_, Fail) => Fail,
            (Unknown, _) | (_, Unknown) => Unknown,
            (Warn, _) | (_, Warn) => Warn,
            _ => Pass,
        };
        summary.push(format!("{sel} {}", result.1))
    }
    Ok((status, summary.join(", ")))
}
