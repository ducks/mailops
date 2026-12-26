use super::*;
use dns::Resolver;
use mailops_core::sender::{Aspect, Assertion, ReturnPath, Sender, Subject, Verification as V};
use std::collections::BTreeMap;

fn flag(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "not reported",
    }
}
fn severity(value: V) -> Status {
    match value {
        V::Verified => Pass,
        V::Failed => Fail,
        V::PreviouslyVerified | V::Unverified | V::Pending | V::NotStarted => Warn,
        V::Unknown | V::TemporaryFailure => Unknown,
        V::Unsupported => Skip,
    }
}
fn verdict(
    c: Check,
    item: &Sender,
    expected: Option<&Assertion>,
) -> (Status, String, Option<String>) {
    let declared = expected.map(|a| a.differences(item)).unwrap_or_default();
    let (mut status, mut text, hash) = if c.id == SENDER_VERIFY.id {
        let mut state = severity(item.verification);
        if item.verified_for_sending == Some(false) || item.sending_enabled == Some(false) {
            state = if matches!(
                item.verification,
                V::Pending | V::NotStarted | V::TemporaryFailure
            ) {
                state
            } else {
                Fail
            };
        }
        let values = (
            item.verification,
            item.verified_for_sending,
            item.sending_enabled,
        );
        (
            state,
            format!(
                "Provider verification {:?}, verified for sending {}, sending enabled {}",
                values.0,
                flag(values.1),
                flag(values.2)
            ),
            history::digest(&values),
        )
    } else if !item.subject.is_domain() && c.id == SENDER_DKIM.id {
        return (
            Skip,
            "No independent domain settings for an address".into(),
            None,
        );
    } else if c.id == SENDER_DKIM.id {
        let Some(d) = &item.dkim else {
            return (
                Unknown,
                "Provider DKIM configuration unavailable".into(),
                None,
            );
        };
        let state = if d.signing_enabled == Some(false) || d.status == V::Failed {
            Fail
        } else if d.weak == Some(true)
            || d.key_bits.is_some_and(|k| k < 2048)
            || d.rotation_pending == Some(true)
            || d.pending_selector.is_some()
        {
            Warn
        } else if d.status == V::Verified && d.signing_enabled.is_none() {
            Unknown
        } else {
            severity(d.status)
        };
        let description = if d.status == V::PreviouslyVerified {
            "Previously verified by provider, current DNS unproven".into()
        } else {
            format!("Provider DKIM {:?}", d.status)
        };
        let mut evidence = vec![description];
        if let Some(enabled) = d.signing_enabled {
            evidence.push(
                if enabled {
                    "signing enabled"
                } else {
                    "signing disabled"
                }
                .into(),
            )
        }
        if d.weak.is_some() {
            evidence.push(format!("weak key {}", flag(d.weak)))
        }
        if let Some(bits) = d.key_bits {
            evidence.push(format!("{bits} bits"))
        }
        if !d.selectors.is_empty() {
            evidence.push(format!("selectors {}", d.selectors.join(", ")))
        }
        if let Some(pending) = &d.pending_selector {
            evidence.push(format!("pending selector {pending}"))
        }
        if d.rotation_pending == Some(true) {
            evidence.push("rotation pending".into())
        }
        (state, evidence.join(", "), history::digest(d))
    } else {
        let path = &item.return_path;
        let (state, msg) = match path {
            ReturnPath::Unknown => (Unknown, "Return path unavailable".into()),
            ReturnPath::Default => (Skip, "Default return path".into()),
            ReturnPath::NotApplicable => (Skip, "No independent return path".into()),
            ReturnPath::Custom {
                domain,
                status,
                mx_failure,
                ..
            } => (
                severity(*status),
                format!(
                    "Custom return path {domain}, provider {status:?}{}",
                    match mx_failure {
                        Some(mailops_core::sender::MxFailure::Reject) => ", reject on MX failure",
                        Some(mailops_core::sender::MxFailure::UseDefault) =>
                            ", fall back to default on MX failure",
                        None => "",
                    }
                ),
            ),
        };
        (state, msg, history::digest(path))
    };
    let aspect = if c.id == SENDER_VERIFY.id {
        Aspect::Verification
    } else if c.id == SENDER_DKIM.id {
        Aspect::Dkim
    } else {
        Aspect::ReturnPath
    };
    for difference in declared.into_iter().filter(|d| d.aspect == aspect) {
        if status != Fail {
            status = if difference.unknown || status == Unknown {
                Unknown
            } else {
                Fail
            };
        }
        text.push_str(&format!(", {}", difference.message));
    }
    (status, text, (status != Unknown).then_some(hash))
}

async fn path_dns(item: &Sender, limit: Duration) -> (Status, String, Option<String>) {
    let (domain, kind, target) = match &item.return_path {
        ReturnPath::Custom {
            domain,
            expected_cname: Some(host),
            ..
        } => (domain, "CNAME", host),
        ReturnPath::Custom {
            domain,
            expected_mx: Some(record),
            ..
        } => (domain, "MX", record),
        _ => return (Skip, "No expected return path record".into(), None),
    };
    match timeout(limit, dns::Dig.lookup(domain, kind)).await {
        Ok(Ok(values)) if values.len() == 1 && values[0].trim_end_matches('.') == target => (
            Pass,
            format!("{domain} {kind} matches provider target"),
            None,
        ),
        Ok(Ok(_)) => (Fail, format!("{domain} missing or mismatched {kind}"), None),
        _ => (Unknown, format!("{kind} lookup unavailable"), None),
    }
}
pub(super) struct Inspection<'a> {
    pub name: &'a str,
    pub config: &'a Config,
    pub opt: &'a Options,
    pub snapshot: Option<&'a Snapshot>,
    pub limit: Duration,
    pub health: &'a Health,
}
impl Inspection<'_> {
    pub async fn run(&self, results: &mut Vec<Finding>) {
        let Self {
            name,
            config,
            opt,
            snapshot,
            limit,
            health,
        } = *self;
        let mut items: BTreeMap<&Subject, (Option<&Sender>, Option<&Assertion>)> = BTreeMap::new();
        for s in config.senders.get(name).into_iter().flatten() {
            items.entry(&s.subject).or_default().1 = Some(s)
        }
        if let Some(s) = snapshot {
            for item in &s.senders {
                items.entry(&item.subject).or_default().0 = Some(item)
            }
        }
        items.retain(|s, _| opt.domain.as_ref().is_none_or(|d| s.domain() == d));
        for check in [SENDER_VERIFY, SENDER_DKIM, SENDER_PATH, PATH_DNS]
            .into_iter()
            .filter(|c| opt.wants(*c))
        {
            if items.is_empty() {
                let (state, reason) = if opt.offline {
                    (Skip, "Offline")
                } else if snapshot.is_none() {
                    (Unknown, "Sender inventory unavailable")
                } else {
                    (Skip, "No matching senders")
                };
                results.push(check.finding(
                    name,
                    opt.domain.as_deref(),
                    Instant::now(),
                    state,
                    reason,
                ));
            }
            for (subject, (item, assertion)) in &items {
                let start = Instant::now();
                let d = subject.domain();
                let (state, reason, fp) = if opt.offline {
                    (Skip, "Offline".into(), None)
                } else if snapshot.is_none() {
                    (Unknown, "Sender inventory unavailable".into(), None)
                } else if let Some(s) = item {
                    if check.id == PATH_DNS.id {
                        if opt.check.iter().any(|v| v == PATH_DNS.id)
                            || health.settings(d).policy.dns == Some(true)
                        {
                            path_dns(s, limit).await
                        } else {
                            (Skip, "Return path DNS disabled".into(), None)
                        }
                    } else {
                        verdict(check, s, *assertion)
                    }
                } else {
                    (
                        Fail,
                        "Declared sender missing".into(),
                        Some(history::digest(&"missing")),
                    )
                };
                let id = history::digest(subject);
                let label = if subject.is_domain() || opt.details {
                    subject.name().to_owned()
                } else {
                    format!("address #{}", &id[..10])
                };
                let mut f =
                    check.finding(name, Some(d), start, state, format!("{label}: {reason}"));
                f.inventory_unavailable = snapshot.is_none() && !opt.offline;
                f.subject_id = Some(id);
                f.fingerprint = fp;
                results.push(f);
            }
        }
    }
}
