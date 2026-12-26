//! MailOps configuration, provider contracts, planning and reconciliation.
pub mod document;
pub mod health;
pub mod provider;
pub mod sender;
use crate::provider::{Capabilities, Map, Result, Support};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub senders: Map<Vec<sender::Assertion>>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub identities: Map<Vec<crate::provider::Identity>>,
    pub version: u32,
    pub providers: Map<Account>,
    #[serde(default)]
    pub mailboxes: Map<Destination>,
    #[serde(default)]
    pub domains: Map<Zone>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Account {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key_env: String,
    pub base_url: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub provider: String,
    pub address: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub provider: String,
    pub catch_all: Option<bool>,
    pub default_mailbox: Option<String>,
    #[serde(default)]
    pub aliases: Map<Route>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Explicit intent is required even for declarations from older imports.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub create_if_missing: bool,
    pub mailboxes: Vec<String>,
    pub enabled: bool,
    pub description: Option<String>,
}

pub fn domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn local(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b))
}
pub fn email(s: &str) -> bool {
    s.len() <= 254
        && s.split_once('@')
            .is_some_and(|(l, d)| local(l) && domain(d))
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
impl Config {
    pub fn parse(input: &str) -> Result<Self> {
        toml::from_str(input).map_err(|e: toml::de::Error| {
            format!(
                "invalid TOML, unknown field or schema mismatch near byte {}",
                e.span().map_or(0, |s| s.start)
            )
        })
    }
    pub fn render(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|_| "cannot serialize configuration".into())
    }
    pub fn validate(&self, resolve: impl Fn(&Account) -> Result<Capabilities>) -> Result<()> {
        if self.version != 1 || self.providers.is_empty() {
            return Err("expected version 1 and at least one provider".into());
        }
        let mut caps = Map::new();
        for (name, a) in &self.providers {
            let env = &a.api_key_env;
            let cap = resolve(a)?;
            if !label(name)
                || !(env.is_empty() && cap.senders.is_some())
                    && (!label(env) || env.contains('-') || env.as_bytes()[0].is_ascii_digit())
            {
                return Err("invalid account or environment variable name".into());
            }
            caps.insert(name.clone(), cap);
        }
        for (name, items) in &self.senders {
            let cap = caps
                .get(name)
                .and_then(|c| c.senders)
                .ok_or("unsupported sender provider or unknown account")?;
            let mut seen = BTreeSet::new();
            for item in items {
                item.validate(cap)?;
                if !seen.insert(&item.subject) {
                    return Err("duplicate sender assertion".into());
                }
            }
        }
        for (name, items) in &self.identities {
            let scope = caps
                .get(name)
                .and_then(|c| c.read_only_identities)
                .ok_or("unsupported identity provider")?;
            let mut keys = BTreeSet::new();
            for item in items {
                let (_, address) = item.key();
                if scope != item.scope()
                    || !email(address)
                    || address.to_ascii_lowercase() != address
                    || !keys.insert(item.key())
                {
                    return Err("invalid, duplicate or unsupported identity".into());
                }
                if let crate::provider::Identity::AutoForward {
                    destination,
                    disposition,
                    filter_destinations,
                    ..
                } = item
                    && (destination.as_deref().is_some_and(|a| !email(a))
                        || filter_destinations.iter().any(|a| !email(a))
                        || destination.is_some() != disposition.is_some()
                        || disposition.as_deref().is_some_and(|v| {
                            !matches!(v, "leaveInInbox" | "archive" | "trash" | "markRead")
                        }))
                {
                    return Err("invalid automatic forwarding assertion".into());
                }
            }
        }
        let mut seen = BTreeSet::new();
        for (name, m) in &self.mailboxes {
            let address = m.address.to_ascii_lowercase();
            if !label(name)
                || !caps
                    .get(&m.provider)
                    .is_some_and(|c| c.mailboxes != Support::Unsupported)
                || address.len() > 254
                || !address
                    .split_once('@')
                    .is_some_and(|(l, d)| local(l) && domain(d))
                || !seen.insert(address)
            {
                return Err(format!(
                    "invalid or duplicate mailbox or unknown provider for {name:?}"
                ));
            }
        }
        for (d, z) in &self.domains {
            if !domain(d) {
                return Err(format!("invalid domain {d:?}"));
            }
            let c = caps.get(&z.provider).ok_or("unknown domain provider")?;
            if c.domains == Support::Unsupported
                && (c.routing == Support::Unsupported || z.aliases.is_empty())
            {
                return Err("unsupported domain inventory".into());
            }
            let check = |n: &String| {
                self.mailboxes
                    .get(n)
                    .is_some_and(|m| m.provider == z.provider)
            };
            if z.catch_all.is_some() && !matches!(c.catch_all, Support::Native | Support::ReadOnly)
                || z.default_mailbox.is_some()
                    && !matches!(c.domain_routing, Support::Native | Support::ReadOnly)
            {
                return Err("unsupported domain settings".into());
            }
            if z.default_mailbox.as_ref().is_some_and(|n| !check(n)) {
                return Err("invalid default mailbox".into());
            }
            for (l, r) in &z.aliases {
                if r.create_if_missing && c.alias_create != Support::Native {
                    return Err("provider does not support alias creation".into());
                }
                if !local(l)
                    || l.to_lowercase() != *l
                    || l.len() + d.len() > 253
                    || !seen.insert(format!("{l}@{d}"))
                {
                    return Err(format!("invalid or duplicate alias {l:?}"));
                }
                if r.mailboxes.is_empty()
                    || !r.mailboxes.iter().all(check)
                    || r.mailboxes.iter().collect::<BTreeSet<_>>().len() != r.mailboxes.len()
                {
                    return Err(format!("invalid mailbox references for {l}@{d}"));
                }
                if !matches!(c.routing, Support::Native | Support::ReadOnly)
                    || !matches!(c.enabled, Support::Native | Support::ReadOnly)
                    || r.description.is_some()
                        && !matches!(c.description, Support::Native | Support::ReadOnly)
                {
                    return Err("unsupported alias settings".into());
                }
            }
        }
        Ok(())
    }
}
mod plan;
pub use plan::*;
mod import;
pub use import::import;
pub mod reconcile;

#[cfg(test)]
mod tests;
