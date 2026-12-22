//! Settings scopes only. Partial responses exclude signatures, SMTP details and filter criteria.
use super::*;
use serde::Deserialize;

pub const CAPS: Capabilities = Capabilities {
    read_only_identities: Some(IdentityScope::MailSettings),
    ..INSPECTION
};
pub fn endpoint(base: Option<&str>) -> Result<String> {
    http::endpoint(base.unwrap_or("https://gmail.googleapis.com"))
}
pub struct Gmail(http::Http);
impl Gmail {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        Ok(Self(http::Http::new(
            format!("{}/gmail/v1/users/me/settings", endpoint(base)?),
            key,
        )?))
    }
}
#[derive(Deserialize)]
struct Senders {
    #[serde(rename = "sendAs")]
    items: Vec<Sender>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sender {
    send_as_email: String,
    #[serde(default)]
    is_primary: bool,
    #[serde(default)]
    is_default: bool,
    verification_status: Option<String>,
}
#[derive(Deserialize)]
struct Forwards {
    #[serde(default, rename = "forwardingAddresses")]
    items: Vec<Target>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Target {
    forwarding_email: String,
    verification_status: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Automatic {
    #[serde(default)]
    enabled: bool,
    email_address: Option<String>,
    disposition: Option<String>,
}
#[derive(Deserialize)]
struct Filters {
    #[serde(default)]
    filter: Vec<Filter>,
}
#[derive(Deserialize)]
struct Filter {
    action: Option<Effect>,
}
#[derive(Deserialize)]
struct Effect {
    forward: Option<String>,
}
fn status(v: Option<&str>) -> Result<Verification> {
    match v {
        Some("accepted") => Ok(Verification::Accepted),
        Some("pending") => Ok(Verification::Pending),
        Some("verificationStatusUnspecified") | None => Ok(Verification::Unknown),
        _ => Err("unknown Gmail verification status".into()),
    }
}
impl Provider for Gmail {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        let senders: Senders = self
            .0
            .read(
                "/sendAs?fields=sendAs(sendAsEmail,isPrimary,isDefault,verificationStatus)",
                None,
            )
            .await?;
        let mut primary = None;
        for sender in senders.items {
            let address = sender.send_as_email.to_ascii_lowercase();
            if sender.is_primary && primary.replace(address.clone()).is_some() {
                return Err("ambiguous Gmail primary address".into());
            }
            s.identities.push(Identity::SendAs {
                address,
                primary: sender.is_primary,
                default: sender.is_default,
                verification: status(sender.verification_status.as_deref())?,
            });
        }
        let address = primary.ok_or("missing Gmail primary address")?;
        let targets:Forwards=self.0.read("/forwardingAddresses?fields=forwardingAddresses(forwardingEmail,verificationStatus)",None).await?;
        for t in targets.items {
            s.identities.push(Identity::ForwardingDestination {
                address: t.forwarding_email.to_ascii_lowercase(),
                verification: status(Some(&t.verification_status))?,
            });
        }
        let auto: Automatic = self.0.read("/autoForwarding", None).await?;
        let filters: Filters = self
            .0
            .read("/filters?fields=filter(action/forward)", None)
            .await?;
        let mut filter_destinations: Vec<_> = filters
            .filter
            .into_iter()
            .filter_map(|f| f.action?.forward)
            .map(|v| v.to_ascii_lowercase())
            .collect();
        filter_destinations.sort();
        let (destination, disposition) = if auto.enabled {
            (
                Some(
                    auto.email_address
                        .ok_or("missing Gmail forwarding address")?
                        .to_ascii_lowercase(),
                ),
                Some(auto.disposition.ok_or("missing Gmail disposition")?),
            )
        } else {
            (None, None)
        };
        s.identities.push(Identity::AutoForward {
            address,
            destination,
            disposition,
            filter_destinations,
        });
        checked(s)
    }
}
impl Writer for Gmail {}
