use super::*;
use crate::transactional::{client, read, selector};
use mailops_core::sender::{Verification, *};
use reqwest::{Client, header::HeaderValue};
use serde::Deserialize;
use std::collections::BTreeSet;
pub const CAPS: Capabilities = Capabilities {
    senders: Some(SenderCapabilities {
        name: "Postmark",
        authentication: "account_token",
        region_required: false,
        domain_verification: false,
        signing_enabled: false,
        historical_dkim: true,
        mx_failure: false,
        email_return_path: false,
        sending_state: false,
        domain_inventory: Support::ReadOnly,
        email_inventory: Support::ReadOnly,
        dkim: Support::ReadOnly,
        return_path: Support::ReadOnly,
        email_verification: Support::ReadOnly,
    }),
    ..INSPECTION
};
const API: &str = "https://api.postmarkapp.com";
pub fn endpoint(base: Option<&str>) -> Result<String> {
    let url = http::endpoint(base.unwrap_or(API))?;
    if url != API {
        return Err("Postmark requires the official account endpoint".into());
    }
    Ok(url)
}
pub struct Postmark {
    client: Client,
    base: String,
    token: HeaderValue,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Page {
    total_count: usize,
    domains: Option<Vec<Row>>,
    sender_signatures: Option<Vec<Row>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    #[serde(rename = "ID")]
    id: u64,
    name: Option<String>,
    domain: Option<String>,
    email_address: Option<String>,
    confirmed: Option<bool>,
    #[serde(rename = "DKIMVerified")]
    verified: Option<bool>,
    #[serde(rename = "WeakDKIM")]
    weak: Option<bool>,
    #[serde(rename = "DKIMHost")]
    host: Option<String>,
    #[serde(rename = "DKIMPendingHost")]
    pending: Option<String>,
    #[serde(rename = "DKIMUpdateStatus")]
    update: Option<String>,
    #[serde(default, deserialize_with = "path_value")]
    return_path_domain: Option<Option<String>>,
    return_path_domain_verified: Option<bool>,
    #[serde(rename = "ReturnPathDomainCNAMEValue")]
    cname: Option<String>,
}
// A missing field provides less evidence than an explicit null.
fn path_value<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}
fn host(value: Option<String>, domain: &str) -> Result<Option<String>> {
    value
        .filter(|s| !s.is_empty())
        .map(|s| {
            let name = s.to_ascii_lowercase();
            let name = name.strip_suffix('.').unwrap_or(&name);
            let prefix = name
                .strip_suffix(&format!("._domainkey.{domain}"))
                .or_else(|| name.strip_suffix("._domainkey"))
                .ok_or("invalid Postmark DKIM host")?;
            selector(prefix, domain)
        })
        .transpose()
}
impl Row {
    fn into_domain(self) -> Result<Sender> {
        use Verification::*;
        let domain = normalize(self.name.as_deref().ok_or("missing Postmark domain")?)?;
        let dkim = Dkim {
            signing_enabled: None,
            status: match self.verified {
                Some(true) => PreviouslyVerified,
                Some(false) => Unverified,
                None => Unknown,
            },
            selectors: host(self.host, &domain)?.into_iter().collect(),
            origin: None,
            parent_region: None,
            key_bits: None,
            weak: self.weak,
            pending_selector: host(self.pending, &domain)?,
            rotation_pending: match self.update.as_deref() {
                Some("Pending") => Some(true),
                Some("Verified") => Some(false),
                _ => None,
            },
            signing_zone: None,
        };
        let return_path = match self.return_path_domain {
            None => ReturnPath::Unknown,
            Some(Some(v)) if !v.is_empty() => ReturnPath::Custom {
                domain: normalize(&v)?,
                status: match self.return_path_domain_verified {
                    Some(true) => Verified,
                    Some(false) => Unverified,
                    None => Unknown,
                },
                mx_failure: None,
                expected_mx: None,
                expected_cname: self
                    .cname
                    .filter(|v| !v.is_empty())
                    .as_deref()
                    .map(normalize)
                    .transpose()?,
            },
            _ if self.return_path_domain_verified == Some(true) => {
                return Err("inconsistent Postmark Return-Path".into());
            }
            _ => ReturnPath::Default,
        };
        Ok(Sender {
            id: self.id.to_string(),
            subject: Subject::Domain { domain },
            verification: Unsupported,
            verified_for_sending: None,
            sending_enabled: None,
            dkim: Some(dkim),
            return_path,
        })
    }
    fn into_email(self) -> Result<Sender> {
        let subject = Subject::Email {
            address: address(
                self.email_address
                    .as_deref()
                    .ok_or("missing signature address")?,
            )?,
        };
        if let Some(d) = self.domain
            && normalize(&d)? != subject.domain()
        {
            return Err("inconsistent signature domain".into());
        }
        Ok(Sender {
            id: self.id.to_string(),
            subject,
            verification: match self.confirmed {
                Some(true) => Verification::Verified,
                Some(false) => Verification::Unverified,
                None => Verification::Unknown,
            },
            verified_for_sending: None,
            sending_enabled: None,
            dkim: None,
            return_path: ReturnPath::NotApplicable,
        })
    }
}
#[derive(Clone, Copy)]
enum Collection {
    Domains,
    Senders,
}
impl Postmark {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        #[cfg(feature = "fixture-transport")]
        if let Some(base) = transactional::fixture("MAILOPS_TEST_POSTMARK_PORT")? {
            if key != "fixture-account-secret" {
                return Err("non-fixture credential".into());
            }
            let mut token = HeaderValue::from_static("fixture-account-secret");
            token.set_sensitive(true);
            return Ok(Self {
                client: client()?,
                base,
                token,
            });
        }
        let mut token = HeaderValue::from_str(key).map_err(|_| "invalid account token")?;
        token.set_sensitive(true);
        Ok(Self {
            client: client()?,
            base: endpoint(base)?,
            token,
        })
    }
    async fn collect(
        &self,
        collection: Collection,
        items: &mut std::collections::BTreeMap<Subject, Sender>,
    ) -> Result<()> {
        let domains = matches!(collection, Collection::Domains);
        let path = if domains { "domains" } else { "senders" };
        let get = |suffix: &str| {
            Ok(self
                .client
                .get(format!("{}/{path}{suffix}", self.base))
                .header("X-Postmark-Account-Token", self.token.clone())
                .header("Accept", "application/json"))
        };
        let mut seen = BTreeSet::new();
        let mut total = None;
        loop {
            let page: Page = read(|| get(&format!("?count=500&offset={}", seen.len()))).await?;
            let rows = if domains {
                page.domains
            } else {
                page.sender_signatures
            }
            .ok_or("missing Postmark collection")?;
            if total
                .replace(page.total_count)
                .is_some_and(|n| n != page.total_count)
                || rows.len() > 500
                || seen.len() + rows.len() > page.total_count
                || rows.is_empty() && seen.len() != page.total_count
            {
                return Err("incomplete or changing Postmark inventory".into());
            }
            for mut row in rows {
                if row.id == 0 || !seen.insert(row.id) {
                    return Err("invalid or repeated Postmark ID".into());
                }
                let detail = if domains {
                    row.host.is_none() || row.return_path_domain.is_none()
                } else {
                    row.confirmed.is_none()
                };
                if detail {
                    let mut full: Row = read(|| get(&format!("/{}", row.id))).await?;
                    if full.id != row.id
                        || if domains {
                            row.name != full.name
                        } else {
                            row.email_address != full.email_address
                        }
                    {
                        return Err("Postmark identity changed during inspection".into());
                    }
                    full.domain = full.domain.or(row.domain);
                    full.verified = full.verified.or(row.verified);
                    full.weak = full.weak.or(row.weak);
                    full.return_path_domain_verified = full
                        .return_path_domain_verified
                        .or(row.return_path_domain_verified);
                    row = full;
                }
                let item = if domains {
                    row.into_domain()?
                } else {
                    row.into_email()?
                };
                if items.insert(item.subject.clone(), item).is_some() {
                    return Err("duplicate Postmark subject".into());
                }
            }
            if seen.len() == page.total_count {
                return Ok(());
            }
        }
    }
}
impl Provider for Postmark {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut items = std::collections::BTreeMap::new();
        self.collect(Collection::Domains, &mut items)
            .await
            .map_err(|e| format!("Postmark domains: {e} (check account token)"))?;
        self.collect(Collection::Senders, &mut items)
            .await
            .map_err(|e| format!("Postmark signatures: {e}"))?;
        Ok(Snapshot {
            senders: items.into_values().collect(),
            ..Default::default()
        })
    }
}
impl Writer for Postmark {}
