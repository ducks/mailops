use crate::http::{self, Http};
use mailops_core::provider::{Support::*, *};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;

pub const CAPS: Capabilities = Capabilities {
    verification: ReadOnly,
    read_only_identities: None,
    senders: None,
    alias_activity: Unsupported,
    alias_create: Unsupported,
    disabled_create: Unsupported,
    routing: Native,
    combined_alias_update: false,
    description: Native,
    enabled: Native,
    domains: ReadOnly,
    mailboxes: ReadOnly,
    catch_all: ReadOnly,
    domain_routing: ReadOnly,
    deletion: Unsupported,
};
pub fn endpoint(base: Option<&str>) -> Result<String> {
    http::endpoint(base.unwrap_or("https://app.addy.io"))
}
pub struct Addy(Http);
impl Addy {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        Ok(Self(Http::new(format!("{}/api/v1", endpoint(base)?), key)?))
    }
}
#[derive(Deserialize)]
struct Collection<T> {
    data: Vec<T>,
}
#[derive(Deserialize)]
struct Recipient {
    id: String,
    email: String,
    active: bool,
    email_verified_at: Option<String>,
}
#[derive(Deserialize)]
struct Zone {
    id: String,
    domain: String,
    active: bool,
    catch_all: bool,
    domain_verified_at: Option<String>,
    domain_mx_validated_at: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    default_recipient: Option<Recipient>,
}
#[derive(Deserialize)]
struct Page {
    data: Vec<Entry>,
    meta: Meta,
}
#[derive(Deserialize)]
struct Meta {
    current_page: usize,
    last_page: usize,
    total: usize,
}
#[derive(Deserialize)]
struct Entry {
    id: String,
    email: String,
    active: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    description: Option<String>,
    recipients: Vec<Recipient>,
    deleted_at: Option<String>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn insert<T>(map: &mut Map<T>, key: String, value: T) -> Result<()> {
    if map.insert(key.to_ascii_lowercase(), value).is_some() {
        return Err("duplicate addy.io address".into());
    }
    Ok(())
}
fn routes(recipients: impl IntoIterator<Item = Recipient>, s: &Snapshot) -> Result<Vec<String>> {
    let mut out = BTreeSet::new();
    for r in recipients {
        let address = r.email.to_ascii_lowercase();
        if !s.mailboxes.get(&address).is_some_and(|m| m.id == r.id) || !out.insert(address) {
            return Err("inconsistent addy.io recipients".into());
        }
    }
    Ok(out.into_iter().collect())
}
impl Provider for Addy {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        let mut ids = BTreeSet::new();
        let boxes: Collection<Recipient> = self.0.read("/recipients", None).await?;
        for r in boxes.data {
            if !valid_id(&r.id) || !ids.insert(r.id.clone()) {
                return Err("invalid recipient identifier".into());
            }
            insert(
                &mut s.mailboxes,
                r.email,
                Mailbox {
                    id: r.id,
                    verified: r.active && r.email_verified_at.is_some(),
                },
            )?;
        }
        let domains: Collection<Zone> = self.0.read("/domains", None).await?;
        for d in domains.data {
            if !valid_id(&d.id) {
                return Err("invalid domain identifier".into());
            }
            let mailboxes = routes(d.default_recipient, &s)?;
            insert(
                &mut s.domains,
                d.domain,
                Domain {
                    id: d.id,
                    verified: d.active
                        && d.domain_verified_at.is_some()
                        && d.domain_mx_validated_at.is_some(),
                    catch_all: d.catch_all,
                    mailboxes,
                },
            )?;
        }
        ids.clear();
        let mut expected = None;
        for n in 1..=10000 {
            let page:Page=self.0.read(&format!("/aliases?with=recipients&sort=email&page%5Bsize%5D=100&page%5Bnumber%5D={n}"),None).await?;
            let m = page.meta;
            if m.current_page != n
                || m.last_page < n
                || *expected.get_or_insert((m.total, m.last_page)) != (m.total, m.last_page)
                || page.data.is_empty() && n < m.last_page
            {
                return Err("inconsistent addy.io pagination".into());
            }
            for a in page.data {
                if !valid_id(&a.id) || !ids.insert(a.id.clone()) || a.deleted_at.is_some() {
                    return Err("unexpected addy.io alias identity".into());
                }
                let mailboxes = routes(a.recipients, &s)?;
                insert(
                    &mut s.aliases,
                    a.email,
                    Alias {
                        id: a.id,
                        enabled: a.active,
                        description: a.description.unwrap_or_default(),
                        mailboxes,
                    },
                )?;
            }
            if n == m.last_page && s.aliases.len() == m.total {
                return Ok(s);
            }
            if n == m.last_page {
                break;
            }
        }
        Err("incomplete addy.io inventory".into())
    }
}
impl Writer for Addy {
    async fn preflight(&self, a: &Action) -> Result<()> {
        match &a.change {
            Change::Toggle { before, after }
                if valid_id(&before.id) && before.enabled != after.enabled =>
            {
                Ok(())
            }
            Change::Update { before, after } if valid_id(&before.id) => {
                if before.mailboxes != after.mailboxes {
                    if before.description != after.description
                        || !(1..=10).contains(&after.mailboxes.len())
                    {
                        return Err("addy.io requires separate updates and 1–10 recipients".into());
                    }
                } else if after.description.chars().count() > 200
                    || after.description.trim() != after.description
                {
                    return Err("addy.io descriptions require at most 200 characters without surrounding whitespace".into());
                }
                Ok(())
            }
            _ => Err("unsupported addy.io action".into()),
        }
    }
    async fn execute(&self, a: &Action, s: &Snapshot) -> Result<Option<String>> {
        self.preflight(a).await?;
        let (method, path, body) = match &a.change {
            Change::Toggle { before, after } if after.enabled => (
                Method::POST,
                "/active-aliases".into(),
                Some(json!({"id":before.id})),
            ),
            Change::Toggle { before, .. } => (
                Method::DELETE,
                format!("/active-aliases/{}", before.id),
                None,
            ),
            Change::Update { before, after } if before.mailboxes != after.mailboxes => {
                let ids = after
                    .mailboxes
                    .iter()
                    .map(|m| {
                        s.mailboxes
                            .get(m)
                            .filter(|b| b.verified)
                            .map(|b| &b.id)
                            .ok_or("unverified recipient")
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                (
                    Method::POST,
                    "/alias-recipients".into(),
                    Some(json!({"alias_id":before.id,"recipient_ids":ids})),
                )
            }
            Change::Update { before, after } => (
                Method::PATCH,
                format!("/aliases/{}", before.id),
                Some(json!({"description":after.description})),
            ),
            _ => return Err("unsupported addy.io action".into()),
        };
        self.0.request(method, &path, body.as_ref()).await?;
        Ok(None)
    }
}
