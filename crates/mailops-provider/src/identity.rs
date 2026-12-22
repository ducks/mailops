//! Read-only assertions for identities that are not explicit forwarding routes.
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityScope {
    MaskedEmail,
    Directory,
    MailSettings,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskState {
    Pending,
    Enabled,
    Disabled,
    Deleted,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    Accepted,
    Pending,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Identity {
    MaskedEmail {
        address: String,
        state: MaskState,
        description: String,
    },
    DirectoryUser {
        address: String,
        active: bool,
    },
    SendAs {
        address: String,
        primary: bool,
        default: bool,
        verification: Verification,
    },
    ForwardingDestination {
        address: String,
        verification: Verification,
    },
    AutoForward {
        address: String,
        destination: Option<String>,
        disposition: Option<String>,
        filter_destinations: Vec<String>,
    },
}
impl Identity {
    pub fn key(&self) -> (&'static str, &str) {
        match self {
            Self::MaskedEmail { address, .. } => ("masked_email", address),
            Self::DirectoryUser { address, .. } => ("directory_user", address),
            Self::SendAs { address, .. } => ("send_as", address),
            Self::ForwardingDestination { address, .. } => ("forwarding_destination", address),
            Self::AutoForward { address, .. } => ("auto_forward", address),
        }
    }
    pub fn scope(&self) -> IdentityScope {
        match self {
            Self::MaskedEmail { .. } => IdentityScope::MaskedEmail,
            Self::DirectoryUser { .. } => IdentityScope::Directory,
            _ => IdentityScope::MailSettings,
        }
    }
}
