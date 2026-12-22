use super::*;
use serde::Serialize;
use std::time::{Duration, UNIX_EPOCH};

#[derive(Serialize)]
struct Candidate<'a> {
    account: &'a str,
    address: String,
    enabled: bool,
    created_at: u64,
    last_activity: Option<u64>,
}

pub async fn lookup(config: &Config, limit: usize) -> Outcome {
    let mut active = Vec::new();
    let mut quiet = Vec::new();
    let mut checked = 0;
    for (name, account) in &config.providers {
        let addresses = config
            .domains
            .iter()
            .filter(|(_, zone)| &zone.provider == name)
            .flat_map(|(domain, zone)| {
                zone.aliases
                    .keys()
                    .map(move |local| format!("{local}@{domain}"))
            })
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            continue;
        }
        let activity = client(account)
            .map_err(remote)?
            .alias_activity()
            .await
            .map_err(remote)?;
        for address in addresses {
            let Some(row) = activity.get(&address) else {
                return Err(remote(
                    "incomplete alias inventory, check drift before ranking".into(),
                ));
            };
            // httpdate formats dates through the last second of year 9999.
            let valid = |seconds| (1..=253_402_300_799u64).contains(&seconds);
            if !valid(row.created_at) || row.last_activity.is_some_and(|time| !valid(time)) {
                return Err(remote("invalid provider activity timestamp".into()));
            }
            let candidate = Candidate {
                account: name,
                address,
                enabled: row.enabled,
                created_at: row.created_at,
                last_activity: row.last_activity,
            };
            if row.last_activity.is_some() {
                active.push(candidate)
            } else {
                quiet.push(candidate)
            }
            checked += 1;
        }
    }
    let retained = active.len();
    let unknown = quiet.len();
    for group in [&mut active, &mut quiet] {
        group.sort_by(|a, b| {
            a.last_activity
                .unwrap_or(a.created_at)
                .cmp(&b.last_activity.unwrap_or(b.created_at))
                .then(a.account.cmp(b.account))
                .then(a.address.cmp(&b.address))
        });
        group.truncate(limit);
    }
    Ok(json!({
        "checked":checked,
        "with_retained_activity":retained,
        "without_retained_activity":unknown,
        "activity_scope":"retained_events_only",
        "least_recent":active,
        "no_recorded_activity":quiet
    }))
}

pub fn print(result: &Value) {
    println!(
        "Checked {} declared aliases ({} with retained activity, {} without)",
        result["checked"], result["with_retained_activity"], result["without_retained_activity"]
    );
    println!("SimpleLogin normally clears events after 14 days. Older use may be unknown.");
    for (group, title, field, label) in [
        (
            "least_recent",
            "Oldest last activity among aliases with retained events",
            "last_activity",
            "last activity",
        ),
        (
            "no_recorded_activity",
            "No retained events (last use unknown, oldest created first)",
            "created_at",
            "created",
        ),
    ] {
        let rows = result[group].as_array().unwrap();
        if rows.is_empty() {
            continue;
        }
        println!("{title}");
        for row in rows {
            let date = httpdate::fmt_http_date(
                UNIX_EPOCH + Duration::from_secs(row[field].as_u64().unwrap()),
            );
            let status = if row["enabled"] == true {
                "enabled"
            } else {
                "disabled"
            };
            println!(
                "  {}  {}  {status}  {label} {date}",
                row["account"].as_str().unwrap(),
                row["address"].as_str().unwrap()
            )
        }
    }
}
