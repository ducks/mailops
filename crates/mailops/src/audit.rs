//! Account-wide inventory checks. Never infer inactivity from absent events.
use super::*;
use mailops_core::provider::Support;
use std::time::{SystemTime, UNIX_EPOCH};

pub async fn run(config: &Config, days: Option<u32>) -> Outcome {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(local)?
        .as_secs();
    let mut accounts = Map::new();
    for (name, settings) in &config.providers {
        let provider = client(settings).map_err(remote)?;
        let caps = provider.capabilities();
        let inventory = provider.discover(&Map::new()).await.map_err(remote)?;
        let mut findings: Map<Vec<String>> = Map::new();
        let mut add =
            |kind: &str, key: &str| findings.entry(kind.into()).or_default().push(key.into());
        use mailops_core::provider::{Identity, MaskState, Verification};
        let declared = config.senders.get(name).into_iter().flatten();
        let by_key: std::collections::BTreeMap<_, _> =
            inventory.senders.iter().map(|s| (&s.subject, s)).collect();
        for item in declared {
            match by_key.get(&item.subject) {
                None => add("missing_declared_senders", item.subject.name()),
                Some(actual) if !item.differences(actual).is_empty() => {
                    add("sender_drift", item.subject.name())
                }
                _ => {}
            }
        }
        for item in &inventory.senders {
            use mailops_core::sender::{ReturnPath, Verification::*};
            if !matches!(item.verification, Verified | Unsupported)
                || item.verified_for_sending == Some(false)
                || item.sending_enabled == Some(false)
            {
                add("sender_verification_attention", item.subject.name())
            }
            if item.subject.is_domain()
                && item.dkim.as_ref().is_none_or(|d| {
                    d.signing_enabled == Some(false)
                        || d.weak == Some(true)
                        || !matches!(d.status, Verified | PreviouslyVerified)
                })
            {
                add("sender_dkim_attention", item.subject.name())
            }
            if matches!(item.return_path,ReturnPath::Custom{status,..} if status!=Verified) {
                add("sender_return_path_attention", item.subject.name())
            }
        }
        for item in &inventory.identities {
            match item {
                Identity::MaskedEmail {
                    address,
                    state,
                    description,
                } => {
                    if *state == MaskState::Disabled {
                        add("disabled_masked_addresses", address)
                    }
                    if description.trim().is_empty() {
                        add("missing_descriptions", address)
                    }
                }
                Identity::DirectoryUser {
                    address,
                    active: false,
                } => add("inactive_directory_users", address),
                Identity::SendAs {
                    address,
                    verification: Verification::Pending,
                    ..
                }
                | Identity::ForwardingDestination {
                    address,
                    verification: Verification::Pending,
                } => add("pending_verification", address),
                Identity::AutoForward {
                    address,
                    destination,
                    filter_destinations,
                    ..
                } => {
                    if destination.is_some() {
                        add("automatic_forwarding", address)
                    }
                    if !filter_destinations.is_empty() {
                        add("filter_forwarding", address)
                    }
                }
                _ => (),
            }
        }
        for (address, alias) in &inventory.aliases {
            if !alias.enabled {
                add("disabled_aliases", address)
            }
            if caps.description != Support::Unsupported && alias.description.trim().is_empty() {
                add("missing_descriptions", address)
            }
            if alias.mailboxes.is_empty() {
                add("no_explicit_route", address)
            }
            if alias
                .mailboxes
                .iter()
                .any(|m| !inventory.mailboxes.contains_key(m))
            {
                add("broken_routes", address)
            }
        }
        for (d, z) in &inventory.domains {
            if z.catch_all {
                add("catch_all_domains", d)
            }
            if z.catch_all && z.mailboxes.is_empty() {
                add("catch_all_destination_unknown", d)
            }
            if z.mailboxes
                .iter()
                .any(|m| !inventory.mailboxes.contains_key(m))
            {
                add("broken_routes", d)
            }
        }
        for (m, b) in &inventory.mailboxes {
            if !b.verified {
                add("unverified_or_unknown_mailboxes", m)
            }
        }
        for m in config.mailboxes.values().filter(|m| m.provider == *name) {
            if !inventory
                .mailboxes
                .contains_key(&m.address.to_ascii_lowercase())
            {
                add("missing_declared_mailboxes", &m.address)
            }
        }
        for (domain, zone) in config.domains.iter().filter(|(_, z)| z.provider == *name) {
            for local in zone.aliases.keys() {
                let key = format!("{local}@{domain}");
                if !inventory.aliases.contains_key(&key) {
                    add("missing_declared_aliases", &key)
                }
            }
        }
        let activity = match days {
            None => "not_requested",
            Some(_) if caps.alias_activity == Support::Unsupported => "unsupported",
            Some(days) => {
                let rows = provider.alias_activity().await.map_err(remote)?;
                let cutoff = now.saturating_sub(u64::from(days) * 86400);
                for (address, a) in &inventory.aliases {
                    let row = rows
                        .get(address)
                        .filter(|row| row.enabled == a.enabled)
                        .ok_or_else(|| remote("inventory changed during activity audit".into()))?;
                    if row.created_at == 0
                        || row.created_at > 253_402_300_799
                        || row
                            .last_activity
                            .is_some_and(|t| t == 0 || t > 253_402_300_799)
                    {
                        return Err(remote("invalid provider activity timestamp".into()));
                    }
                    match row.last_activity {
                        None => add("no_retained_activity", address),
                        Some(t) if t < cutoff => {
                            add("last_retained_activity_before_cutoff", address)
                        }
                        _ => (),
                    }
                }
                "retained_events_only"
            }
        };
        let counts: Map<_> = findings.iter().map(|(k, v)| (k.clone(), v.len())).collect();
        accounts.insert(name.clone(),json!({"inventory":{"senders":inventory.senders.len(),"identities":inventory.identities.len(),"aliases":inventory.aliases.len(),"mailboxes":inventory.mailboxes.len(),"domains":inventory.domains.len()},"activity":activity,"activity_days":days,"counts":counts,"findings":findings}));
    }
    Ok(json!({"accounts":accounts}))
}

pub fn print(report: &Value, details: bool) {
    for (name, r) in report["accounts"].as_object().unwrap() {
        let i = &r["inventory"];
        println!(
            "{name}  {} aliases, {} domains, {} mailboxes, {} identities",
            i["aliases"], i["domains"], i["mailboxes"], i["identities"]
        );
        if i["senders"] != 0 {
            println!("  {} senders", i["senders"])
        }
        match r["activity"].as_str() {
            Some("unsupported") => println!("  Activity unavailable"),
            Some("retained_events_only") => println!(
                "  Checking {} days. Older events may expire. Missing history leaves last use unknown.",
                r["activity_days"]
            ),
            _ => (),
        }
        if r["findings"].as_object().unwrap().is_empty() {
            println!("  No findings")
        }
        for (kind, rows) in r["findings"].as_object().unwrap() {
            println!("  {:>5}  {}", r["counts"][kind], kind.replace('_', " "));
            if details {
                for row in rows.as_array().unwrap() {
                    println!("         {}", row.as_str().unwrap().escape_debug())
                }
            }
        }
    }
}
