//! Normalized data at the provider boundary. IDs are opaque within an account.
mod identity;
pub use identity::*;
use serde::{Deserialize, Serialize};
pub type Map<T> = std::collections::BTreeMap<String, T>;
pub type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Native,
    ReadOnly,
    ExternalVerification,
    Unsupported,
}
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Capabilities {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub senders: Option<crate::sender::SenderCapabilities>,
    pub verification: Support,
    pub read_only_identities: Option<IdentityScope>,
    pub alias_activity: Support,
    pub alias_create: Support,
    pub disabled_create: Support,
    pub routing: Support,
    pub combined_alias_update: bool,
    pub description: Support,
    pub enabled: Support,
    pub domains: Support,
    pub mailboxes: Support,
    pub catch_all: Support,
    pub domain_routing: Support,
    pub deletion: Support,
}
#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub senders: Vec<crate::sender::Sender>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identities: Vec<Identity>,
    pub aliases: Map<Alias>,
    pub domains: Map<Domain>,
    pub mailboxes: Map<Mailbox>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Alias {
    pub id: String,
    pub enabled: bool,
    pub description: String,
    pub mailboxes: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Domain {
    pub id: String,
    pub verified: bool,
    pub catch_all: bool,
    pub mailboxes: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mailbox {
    pub id: String,
    pub verified: bool,
}

/// Ephemeral inspection data in Unix seconds, excluded from reconciliation.
#[derive(Debug, Clone, Copy)]
pub struct AliasActivity {
    pub enabled: bool,
    pub created_at: u64,
    pub last_activity: Option<u64>,
}

#[allow(async_fn_in_trait)]
pub trait Provider {
    fn capabilities(&self) -> Capabilities;
    async fn alias_activity(&self) -> Result<Map<AliasActivity>> {
        Err("provider does not support alias activity".into())
    }

    /// Authoritative inventory with identifiers for planning and mutations.
    async fn observe(&self) -> Result<Snapshot>;

    /// Resolve a declared resource for adoption without taking ownership.
    async fn lookup_id(&self, resource: &str) -> Result<Option<String>> {
        let snapshot = self.observe().await?;
        Ok(if resource.contains('@') {
            snapshot.aliases.get(resource).map(|a| a.id.clone())
        } else {
            snapshot.domains.get(resource).map(|d| d.id.clone())
        })
    }

    /// Inventory for review. All managed IDs must be independently verified.
    async fn review(&self, _managed: &Map<String>, _declared: usize) -> Result<Snapshot> {
        self.observe().await
    }

    /// Repeat the observation with the same identity coverage as the reviewed plan.
    async fn refresh(&self, _expected: &Snapshot) -> Result<Snapshot> {
        self.observe().await
    }

    /// Inventory for import and drift. Unmanaged aliases may have
    /// empty IDs. Verify managed identities against the provider independently.
    async fn discover(&self, _managed_aliases: &Map<String>) -> Result<Snapshot> {
        self.observe().await
    }
}

/// One remote mutation. No generic retry is safe for this interface.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "operation")]
pub enum Change {
    Create { after: Alias },
    Update { before: Alias, after: Alias },
    Toggle { before: Alias, after: Alias },
    ConfigureDomain { before: Domain, after: Domain },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Action {
    pub account: String,
    pub resource: String,
    #[serde(flatten)]
    pub change: Change,
}
#[allow(async_fn_in_trait)]
pub trait Writer: Provider {
    async fn preflight(&self, _action: &Action) -> Result<()> {
        Err("read-only provider".into())
    }
    /// On creation return the assigned identifier.
    async fn execute(&self, _action: &Action, _current: &Snapshot) -> Result<Option<String>> {
        Err("read-only provider".into())
    }
}
