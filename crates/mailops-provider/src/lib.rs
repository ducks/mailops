//! Normalized data at the provider boundary. IDs are opaque within an account.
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
    pub alias_create: Support,
    pub disabled_create: Support,
    pub routing: Support,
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

#[allow(async_fn_in_trait)]
pub trait Provider {
    fn capabilities(&self) -> Capabilities;
    async fn observe(&self) -> Result<Snapshot>;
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
    async fn preflight(&self, action: &Action) -> Result<()>;
    /// On creation return the assigned identifier.
    async fn execute(&self, action: &Action, current: &Snapshot) -> Result<Option<String>>;
}
