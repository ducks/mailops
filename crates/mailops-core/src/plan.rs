use super::*;
use crate::provider::{Action, Alias, Change, Snapshot};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Owner {
    pub account: String,
    pub settings: Account,
    pub id: String,
}
pub type Managed = Map<Owner>;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub version: u32,
    pub journal_revision: usize,
    #[serde(default)]
    pub ownership_revision: u64,
    pub desired: Config,
    pub observed: Map<Snapshot>,
    pub managed: Managed,
    pub actions: Vec<Action>,
    pub conflicts: Vec<String>,
    pub unmanaged: Vec<String>,
}
impl Plan {
    pub fn drift(&self) -> bool {
        !self.actions.is_empty() || !self.conflicts.is_empty()
    }
    pub fn current(&self, reviewed: &Self) -> Result<()> {
        if self != reviewed {
            return Err("stale plan: review a fresh plan".into());
        }
        if !self.conflicts.is_empty() {
            return Err("resolve plan conflicts first".into());
        }
        Ok(())
    }
    fn action(&mut self, account: &str, key: &str, change: Change) {
        self.actions.push(Action {
            account: account.into(),
            resource: key.into(),
            change,
        })
    }
    fn conflict(&mut self, key: &str, why: &str) {
        self.conflicts.push(format!("{key}: {why}"))
    }
    fn owned(&mut self, key: &str, account: &str, id: &str) -> bool {
        match self.managed.get(key) {
            Some(owner)
                if owner.account == account
                    && owner.settings == self.desired.providers[account]
                    && owner.id == id =>
            {
                true
            }
            Some(_) => {
                self.conflict(key, "managed provider or ID changed");
                false
            }
            None => {
                self.unmanaged.push(key.into());
                false
            }
        }
    }
}
pub fn resource_account<'a>(c: &'a Config, key: &str) -> Result<&'a str> {
    let (local, domain) = key
        .split_once('@')
        .map_or((None, key), |(l, d)| (Some(l), d));
    let z = c.domains.get(domain).ok_or("domain not declared")?;
    if local.is_some_and(|l| !z.aliases.contains_key(l)) {
        return Err("alias not declared".into());
    }
    Ok(&z.provider)
}

pub fn owner(c: &Config, key: &str, id: Option<String>) -> Result<Owner> {
    let account = resource_account(c, key)?;
    Ok(Owner {
        account: account.to_owned(),
        settings: c.providers[account].clone(),
        id: id
            .filter(|id| !id.is_empty())
            .ok_or("resource must be declared and present remotely")?,
    })
}

pub fn observed_owner(c: &Config, s: &Map<Snapshot>, key: &str) -> Result<Owner> {
    let account = resource_account(c, key)?;
    let remote = s.get(account).ok_or("account missing")?;
    let id = if key.contains('@') {
        remote.aliases.get(key).map(|a| a.id.clone())
    } else {
        remote.domains.get(key).map(|d| d.id.clone())
    };
    owner(c, key, id)
}

pub fn plan(
    c: &Config,
    observed: &Map<Snapshot>,
    managed: &Managed,
    resolve: impl Fn(&Account) -> Result<Capabilities>,
) -> Result<Plan> {
    c.validate(&resolve)?;
    let mut p = Plan {
        version: 1,
        journal_revision: 0,
        ownership_revision: 0,
        desired: c.clone(),
        observed: observed.clone(),
        managed: managed.clone(),
        actions: vec![],
        conflicts: vec![],
        unmanaged: vec![],
    };
    for (account, items) in &c.senders {
        let remote = &observed
            .get(account)
            .ok_or("missing sender inventory")?
            .senders;
        let actual: std::collections::BTreeMap<_, _> =
            remote.iter().map(|s| (&s.subject, s)).collect();
        if actual.len() != remote.len() {
            return Err("duplicate sender inventory".into());
        }
        for item in items {
            let key = format!("{account} / {} (read-only sender)", item.subject.name());
            if let Some(sender) = actual.get(&item.subject) {
                for difference in item.differences(sender) {
                    p.conflict(&key, &difference.message)
                }
            } else {
                p.conflict(&key, "missing sender")
            }
        }
    }
    for (account, items) in &c.identities {
        let actual: std::collections::BTreeMap<_, _> = observed
            .get(account)
            .ok_or("missing account inventory")?
            .identities
            .iter()
            .map(|i| (i.key(), i))
            .collect();
        for item in items {
            if actual.get(&item.key()).copied() != Some(item) {
                let (kind, address) = item.key();
                p.conflict(
                    &format!("{account} {kind} {address}"),
                    "read-only identity changed or missing",
                );
            }
        }
    }
    let address = |n: &str| c.mailboxes[n].address.to_ascii_lowercase();
    for (n, m) in &c.mailboxes {
        let s = observed
            .get(&m.provider)
            .ok_or("missing account inventory")?;
        if !s.mailboxes.contains_key(&address(n)) {
            p.conflict(n, "destination mailbox missing")
        }
    }
    for (d, z) in &c.domains {
        let account = &z.provider;
        let caps = resolve(&c.providers[account])?;
        let s = observed.get(account).ok_or("missing account inventory")?;
        let verified = |routes: &[String]| {
            routes
                .iter()
                .all(|m| s.mailboxes.get(m).is_some_and(|b| b.verified))
        };
        let domain = s.domains.get(d);
        if let Some(before) = domain {
            let owned = p.owned(d, account, &before.id);
            let mut after = before.clone();
            if let Some(v) = z.catch_all {
                after.catch_all = v
            }
            if let Some(m) = &z.default_mailbox {
                after.mailboxes = vec![address(m)]
            }
            if &after != before {
                if before.catch_all != after.catch_all && caps.catch_all != Support::Native
                    || before.mailboxes != after.mailboxes && caps.domain_routing != Support::Native
                {
                    p.conflict(d, "read-only domain setting differs")
                } else if !owned {
                    p.conflict(
                        d,
                        "run mailops manage for this domain before changing routing",
                    )
                } else if !before.verified
                    || !verified(&after.mailboxes)
                    || after.catch_all && z.default_mailbox.is_none()
                {
                    p.conflict(
                        d,
                        "requires verified domain and explicit verified catch-all destination",
                    )
                } else {
                    p.action(
                        account,
                        d,
                        Change::ConfigureDomain {
                            before: before.clone(),
                            after,
                        },
                    )
                }
            }
        } else if z.catch_all.is_some()
            || z.default_mailbox.is_some()
            || managed.contains_key(d)
            || z.aliases.is_empty()
        {
            p.conflict(d, "custom domain missing")
        }
        for (l, r) in &z.aliases {
            let key = format!("{l}@{d}");
            let mut mailboxes: Vec<_> = r.mailboxes.iter().map(|m| address(m)).collect();
            mailboxes.sort();
            let Some(old) = s.aliases.get(&key) else {
                if managed.contains_key(&key) {
                    p.conflict(&key, "managed alias missing")
                } else if !r.create_if_missing {
                    p.conflict(
                        &key,
                        "declared alias missing; investigate before explicitly requesting creation",
                    )
                } else if caps.alias_create != Support::Native
                    || !r.enabled && caps.disabled_create != Support::Native
                    || !domain.is_some_and(|v| v.verified)
                    || !verified(&mailboxes)
                {
                    p.conflict(&key,"creation requires supported initial status, verified custom domain and destinations")
                } else {
                    p.action(
                        account,
                        &key,
                        Change::Create {
                            after: Alias {
                                id: String::new(),
                                enabled: r.enabled,
                                description: r.description.clone().unwrap_or_default(),
                                mailboxes,
                            },
                        },
                    )
                }
                continue;
            };
            let owned = p.owned(&key, account, &old.id);
            let mut target = old.clone();
            target.mailboxes = mailboxes;
            target.enabled = r.enabled;
            if let Some(v) = &r.description {
                target.description = v.clone()
            }
            if &target == old {
                continue;
            }
            if old.enabled != target.enabled && caps.enabled != Support::Native
                || old.description != target.description && caps.description != Support::Native
                || old.mailboxes != target.mailboxes && caps.routing != Support::Native
            {
                p.conflict(&key, "read-only alias setting differs");
                continue;
            }
            if !owned {
                p.conflict(&key, "run mailops manage for this alias before editing");
                continue;
            }
            if (old.mailboxes != target.mailboxes || !old.enabled && target.enabled)
                && !verified(&target.mailboxes)
            {
                p.conflict(&key, "unverified destination");
                continue;
            }
            // Disable before changing routes. Enable only after routing is verified.
            let mut before = old.clone();
            if before.enabled && !target.enabled {
                let mut after = before.clone();
                after.enabled = false;
                p.action(
                    account,
                    &key,
                    Change::Toggle {
                        before,
                        after: after.clone(),
                    },
                );
                before = after;
            }
            // Some providers expose separate metadata and recipient endpoints.
            if !caps.combined_alias_update
                && before.description != target.description
                && before.mailboxes != target.mailboxes
            {
                let mut after = before.clone();
                after.description.clone_from(&target.description);
                p.action(
                    account,
                    &key,
                    Change::Update {
                        before,
                        after: after.clone(),
                    },
                );
                before = after;
            }
            let mut updated = target.clone();
            updated.enabled = before.enabled;
            if before != updated {
                p.action(
                    account,
                    &key,
                    Change::Update {
                        before,
                        after: updated.clone(),
                    },
                )
            }
            if updated != target {
                p.action(
                    account,
                    &key,
                    Change::Toggle {
                        before: updated,
                        after: target,
                    },
                )
            }
        }
    }
    for key in managed.keys() {
        if observed_owner(c, observed, key).is_err()
            && !p
                .conflicts
                .iter()
                .any(|x| x.starts_with(&format!("{key}:")))
        {
            p.conflict(
                key,
                "managed resource missing from configuration or inventory; preserved",
            )
        }
    }
    Ok(p)
}
