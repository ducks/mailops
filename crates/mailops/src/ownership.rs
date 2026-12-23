//! Offline selection followed by one local state change. Never call a provider writer.
use super::*;
use mailops_core::{Managed, resource_account};
use std::{collections::BTreeSet, path::Path};

#[derive(clap::Args)]
pub struct Selection {
    /// One existing alias address or custom domain. Acts immediately.
    #[arg(conflicts_with_all=["domain","pattern","alias","all","yes"])]
    resource: Option<String>,
    /// Select aliases under this exact domain, excluding the domain itself.
    #[arg(long,conflicts_with_all=["alias","all"])]
    domain: Option<String>,
    /// Match complete addresses, with * for any sequence. Quote the pattern.
    #[arg(long,conflicts_with_all=["alias","all"])]
    pattern: Option<String>,
    /// Select an exact alias. Repeat to select several.
    #[arg(long, conflicts_with = "all")]
    alias: Vec<String>,
    /// Select all aliases, excluding domain resources.
    #[arg(long)]
    all: bool,
    /// Commit the current bulk selection. Without this flag, preview offline.
    #[arg(long)]
    yes: bool,
}

// Only '*' is special. All other characters, including '+' and '.', are literal.
fn matches_address(pattern: &str, address: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut remaining) = address.strip_prefix(parts.next().unwrap()) else {
        return false;
    };
    let Some(last) = parts.next_back() else {
        return remaining.is_empty();
    };
    let Some(middle) = remaining.strip_suffix(last) else {
        return false;
    };
    remaining = middle;
    for piece in parts {
        let Some((_, tail)) = remaining.split_once(piece) else {
            return false;
        };
        remaining = tail;
    }
    true
}

impl Selection {
    fn select(&self, c: &Config, managed: &Managed, manage: bool) -> Result<BTreeSet<String>> {
        if let Some(key) = &self.resource {
            return Ok(BTreeSet::from([key.clone()]));
        }
        if !self.alias.is_empty() {
            if self.alias.iter().any(|k| !mailops_core::email(k)) {
                return Err("--alias requires full addresses".into());
            }
            return Ok(self.alias.iter().cloned().collect());
        }
        if self.domain.is_none() && self.pattern.is_none() && !self.all {
            return Err("specify a resource, --domain, --pattern, --alias or --all".into());
        }
        if self.pattern.as_deref() == Some("") {
            return Err("empty address pattern".into());
        }
        if let Some(d) = &self.domain
            && !c.domains.contains_key(d)
            && (manage || !managed.keys().any(|k| k.ends_with(&format!("@{d}"))))
        {
            return Err("unknown domain".into());
        }
        let mut keys = BTreeSet::new();
        for (domain, zone) in &c.domains {
            for local in zone.aliases.keys() {
                keys.insert(format!("{local}@{domain}"));
            }
        }
        // Releases must still work after a declaration has been removed.
        if !manage {
            keys.extend(managed.keys().filter(|k| k.contains('@')).cloned())
        }
        keys.retain(|k| {
            self.domain
                .as_ref()
                .is_none_or(|d| k.split_once('@').is_some_and(|(_, z)| z == d))
                && self.pattern.as_ref().is_none_or(|p| matches_address(p, k))
        });
        Ok(keys)
    }

    pub async fn run(&self, path: &Path, c: &Config, manage: bool) -> Outcome {
        let preview = self.resource.is_none() && !self.yes;
        let mut store = if preview {
            Store::preview(path).map_err(local)?
        } else {
            Some(Store::open(path).map_err(local)?)
        };
        let empty = Managed::new();
        let existing = store.as_ref().map_or(&empty, |s| &s.state.managed);
        let keys = self.select(c, existing, manage).map_err(invalid)?;
        let mut accounts = BTreeSet::new();
        let mut changes = Vec::new();
        for key in &keys {
            if let Some(s) = &store {
                s.check_ownership_change(key).map_err(local)?
            }
            let old = existing.get(key);
            if manage || old.is_none() {
                let account = resource_account(c, key).map_err(invalid)?;
                if old.is_some_and(|owner| {
                    owner.account != account || owner.settings != c.providers[account]
                }) {
                    return Err(local(
                        "existing ownership differs; inspect state before releasing it",
                    ));
                }
                accounts.insert(account);
            }
            if manage == old.is_none() {
                changes.push(key.clone())
            }
        }
        if !preview {
            let mut updated = existing.clone();
            if manage {
                let mut snapshots = Map::new();
                if self.resource.is_none() {
                    for account in accounts {
                        let snapshot = client(&c.providers[account])
                            .map_err(remote)?
                            .observe()
                            .await
                            .map_err(remote)?;
                        snapshots.insert(account.to_owned(), snapshot);
                    }
                }
                for key in &keys {
                    let owner = if self.resource.is_some() {
                        let account = resource_account(c, key).map_err(invalid)?;
                        let id = client(&c.providers[account])
                            .map_err(remote)?
                            .lookup_id(key)
                            .await
                            .map_err(remote)?;
                        mailops_core::owner(c, key, id).map_err(invalid)?
                    } else {
                        mailops_core::observed_owner(c, &snapshots, key)
                            .map_err(|e| invalid(format!("{key}: {e}")))?
                    };
                    if existing.get(key).is_some_and(|old| old != &owner) {
                        return Err(local(
                            "existing ownership differs; inspect state before releasing it",
                        ));
                    }
                    updated.insert(key.clone(), owner);
                }
            } else {
                for key in &changes {
                    updated.remove(key);
                }
            }
            store
                .as_mut()
                .expect("commit holds lock")
                .replace_managed(updated)
                .map_err(local)?;
        }
        if let Some(resource) = &self.resource {
            let label = if manage { "managed" } else { "unmanaged" };
            return Ok(json!({(label):resource,"changed":!changes.is_empty()}));
        }
        Ok(
            json!({"ownership":if manage{"manage"}else{"unmanage"},"preview":preview,"selected":keys.len(),"unchanged":keys.len()-changes.len(),"changes":changes}),
        )
    }
}

pub fn print(v: &Value) {
    let preview = v["preview"] == true;
    let verb = v["ownership"].as_str().unwrap();
    let changes = v["changes"].as_array().unwrap();
    println!(
        "{} {verb}  {} selected, {} unchanged, {} changes",
        if preview { "Preview" } else { "Completed" },
        v["selected"],
        v["unchanged"],
        changes.len()
    );
    for key in changes {
        println!("  {}", key.as_str().unwrap().escape_debug())
    }
    if preview && !changes.is_empty() {
        println!("Offline preview. Repeat with --yes to commit the current selection.")
    }
}
