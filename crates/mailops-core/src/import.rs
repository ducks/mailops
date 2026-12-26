use super::*;
use crate::provider::Snapshot;

pub fn import(
    name: &str,
    account: Account,
    caps: Capabilities,
    s: &Snapshot,
    domains: &[String],
    aliases: &[String],
) -> Result<(Config, Vec<String>)> {
    let mut c = Config {
        senders: Map::new(),
        identities: Map::new(),
        version: 1,
        providers: Map::from([(name.to_owned(), account)]),
        domains: Map::new(),
        mailboxes: Map::new(),
    };
    let mut warnings = if caps.routing == Support::Unsupported {
        Vec::new()
    } else {
        vec!["Only routes, enabled status, notes, catch-all and single domain defaults are represented. Review other settings in the provider dashboard.".to_string()]
    };
    let mut names = Map::new();
    for (address, m) in &s.mailboxes {
        names.insert(address.clone(), format!("box_{}", m.id));
    }
    let filtered = !domains.is_empty() || !aliases.is_empty();
    if caps.senders.is_some() {
        let mut selected: Vec<_> = s
            .senders
            .iter()
            .filter(|item| {
                !filtered
                    || domains.iter().any(|d| d == item.subject.domain())
                    || aliases.iter().any(|a| a == item.subject.name())
            })
            .map(|s| s.imported())
            .collect();
        selected.sort_by(|a, b| a.subject.cmp(&b.subject));
        if !selected.is_empty() {
            c.senders.insert(name.into(), selected);
        }
    }
    let selected: Vec<_> = s
        .identities
        .iter()
        .filter(|i| {
            let address = i.key().1;
            !filtered
                || aliases.iter().any(|a| a == address)
                || domains.iter().any(|d| address.ends_with(&format!("@{d}")))
        })
        .cloned()
        .collect();
    if !selected.is_empty() {
        c.identities.insert(name.into(), selected);
    }
    for d in domains {
        if !s.domains.contains_key(d)
            && !s.senders.iter().any(|i| i.subject.domain() == d)
            && !s
                .identities
                .iter()
                .any(|i| i.key().1.ends_with(&format!("@{d}")))
            && !s.aliases.keys().any(|a| a.ends_with(&format!("@{d}")))
        {
            return Err(format!("unknown domain {d:?}"));
        }
    }
    for a in aliases {
        if !s
            .senders
            .iter()
            .any(|i| !i.subject.is_domain() && i.subject.name() == a)
            && !s.aliases.contains_key(a)
            && !s.identities.iter().any(|i| i.key().1 == a)
        {
            return Err(format!("unknown alias {a:?}"));
        }
    }
    for (d, remote) in &s.domains {
        if filtered
            && !domains.contains(d)
            && !aliases.iter().any(|a| a.ends_with(&format!("@{d}")))
        {
            continue;
        }
        let default_mailbox = match remote.mailboxes.as_slice() {
            _ if caps.domain_routing == Support::Unsupported => None,
            [address] => Some(names.get(address).ok_or("unknown domain mailbox")?.clone()),
            _ => {
                warnings.push(format!("{d}: omitted non-single domain default"));
                None
            }
        };
        c.domains.insert(
            d.clone(),
            Zone {
                provider: name.into(),
                catch_all: (caps.catch_all != Support::Unsupported).then_some(remote.catch_all),
                default_mailbox,
                aliases: Map::new(),
            },
        );
    }
    for (address, a) in &s.aliases {
        let (l, d) = address.split_once('@').ok_or("malformed remote address")?;
        if filtered && !domains.iter().any(|v| v == d) && !aliases.contains(address) {
            continue;
        }
        if !local(l) || !domain(d) || a.mailboxes.is_empty() {
            warnings.push(format!("cannot represent {address:?}"));
            continue;
        }
        let z = c.domains.entry(d.into()).or_insert_with(|| Zone {
            provider: name.into(),
            catch_all: None,
            default_mailbox: None,
            aliases: Map::new(),
        });
        z.aliases.insert(
            l.into(),
            Route {
                create_if_missing: false,
                enabled: a.enabled,
                description: (caps.description != Support::Unsupported)
                    .then(|| a.description.clone()),
                mailboxes: a
                    .mailboxes
                    .iter()
                    .map(|m| {
                        names
                            .get(m)
                            .cloned()
                            .ok_or_else(|| "unknown alias mailbox".to_string())
                    })
                    .collect::<Result<_>>()?,
            },
        );
    }
    for (address, key) in names {
        if !filtered
            || c.domains.values().any(|z| {
                z.default_mailbox.as_ref() == Some(&key)
                    || z.aliases.values().any(|r| r.mailboxes.contains(&key))
            })
        {
            c.mailboxes.insert(
                key,
                Destination {
                    provider: name.into(),
                    address,
                },
            );
        }
    }
    Ok((c, warnings))
}
