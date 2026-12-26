//! Zone-scoped Email Routing inventory. Resolve the owning account from the zone.
use crate::http::{self, Http};
use mailops_core::provider::{Support::*, *};
use serde::{Deserialize, de::DeserializeOwned};
use std::collections::BTreeSet;

pub const CAPS: Capabilities = Capabilities {
    verification: ReadOnly,
    read_only_identities: None,
    senders: None,
    alias_activity: Unsupported,
    alias_create: Unsupported,
    disabled_create: Unsupported,
    routing: ReadOnly,
    combined_alias_update: false,
    description: ReadOnly,
    enabled: ReadOnly,
    domains: ReadOnly,
    mailboxes: ReadOnly,
    catch_all: ReadOnly,
    domain_routing: ReadOnly,
    deletion: Unsupported,
};
fn id(s: &str) -> Result<&str> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid Cloudflare identifier".into());
    }
    Ok(s)
}
pub fn endpoint(base: Option<&str>) -> Result<String> {
    let msg = "set base_url to https://api.cloudflare.com/client/v4/zones/<zone_id>";
    let url = http::endpoint(base.ok_or(msg)?)?;
    let (root, zone) = url.rsplit_once("/zones/").ok_or(msg)?;
    if !root.ends_with("/client/v4") {
        return Err(msg.into());
    }
    id(zone)?;
    Ok(url)
}
pub struct Cloudflare {
    http: Http,
    zone: String,
}
#[derive(Deserialize)]
struct Response<T> {
    success: bool,
    result: T,
    result_info: Option<Info>,
}
#[derive(Deserialize)]
struct Info {
    page: usize,
    total_count: usize,
    total_pages: Option<usize>,
}
#[derive(Deserialize)]
struct Account {
    id: String,
}
#[derive(Deserialize)]
struct Zone {
    id: String,
    name: String,
    account: Account,
    status: String,
}
#[derive(Deserialize)]
struct Address {
    id: String,
    email: String,
    verified: Option<String>,
}
#[derive(Deserialize)]
struct Matcher {
    r#type: String,
    field: Option<String>,
    value: Option<String>,
}
#[derive(Deserialize)]
struct Effect {
    r#type: String,
    value: Option<Vec<String>>,
}
#[derive(Deserialize)]
struct Rule {
    id: String,
    enabled: bool,
    name: Option<String>,
    matchers: Vec<Matcher>,
    actions: Vec<Effect>,
}
impl Rule {
    fn forward(&self, s: &Snapshot) -> Result<Vec<String>> {
        let [effect] = self.actions.as_slice() else {
            return Err("unsupported Cloudflare action count".into());
        };
        let Some([dest]) = effect.value.as_deref() else {
            return Err("expected one Cloudflare forwarding destination".into());
        };
        let address = dest.to_ascii_lowercase();
        if effect.r#type != "forward" || !s.mailboxes.contains_key(&address) {
            return Err("unsupported action or unknown Cloudflare destination".into());
        }
        Ok(vec![address])
    }
}
impl Cloudflare {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        let url = endpoint(base)?;
        let (root, zone) = url.rsplit_once("/zones/").ok_or("missing zone")?;
        Ok(Self {
            http: Http::new(root.into(), key)?,
            zone: zone.into(),
        })
    }
    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Response<T>> {
        let response: Response<T> = self.http.read(path, None).await?;
        if !response.success {
            return Err("Cloudflare rejected request".into());
        }
        Ok(response)
    }
    async fn list<T: DeserializeOwned>(&self, path: &str) -> Result<Vec<T>> {
        let mut items = Vec::new();
        let mut total = None;
        for page in 1..=10000 {
            let r: Response<Vec<T>> = self.get(&format!("{path}?page={page}&per_page=20")).await?;
            let i = r.result_info.ok_or("missing Cloudflare page metadata")?;
            if i.page != page || *total.get_or_insert(i.total_count) != i.total_count {
                return Err("inconsistent Cloudflare pagination".into());
            }
            let empty = r.result.is_empty();
            items.extend(r.result);
            if items.len() == i.total_count && i.total_pages.is_none_or(|n| n.max(1) == page) {
                return Ok(items);
            }
            if empty || items.len() >= i.total_count || i.total_pages.is_some_and(|n| n <= page) {
                break;
            }
        }
        Err("incomplete Cloudflare inventory".into())
    }
}
impl Provider for Cloudflare {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        let path = format!("/zones/{}", self.zone);
        let z: Zone = self.get(&path).await?.result;
        if z.id != self.zone || !mailops_core::domain(&z.name) {
            return Err("unexpected Cloudflare zone".into());
        }
        let account = id(&z.account.id)?;
        let mut ids = BTreeSet::new();
        for a in self
            .list::<Address>(&format!("/accounts/{account}/email/routing/addresses"))
            .await?
        {
            if !ids.insert(id(&a.id)?.to_owned())
                || s.mailboxes
                    .insert(
                        a.email.to_ascii_lowercase(),
                        Mailbox {
                            id: a.id,
                            verified: a.verified.is_some(),
                        },
                    )
                    .is_some()
            {
                return Err("duplicate Cloudflare destination".into());
            }
        }
        let rules = format!("{path}/email/routing/rules");
        let catch: Rule = self.get(&format!("{rules}/catch_all")).await?.result;
        if !matches!(catch.matchers.as_slice(),[m] if m.r#type=="all") {
            return Err("unexpected Cloudflare catch-all matcher".into());
        }
        let drop = matches!(catch.actions.as_slice(),[a] if a.r#type=="drop");
        let mailboxes = if drop { vec![] } else { catch.forward(&s)? };
        s.domains.insert(
            z.name.clone(),
            Domain {
                id: z.id,
                verified: z.status == "active",
                catch_all: catch.enabled && !drop,
                mailboxes,
            },
        );
        ids.clear();
        for r in self.list::<Rule>(&rules).await? {
            let [m] = r.matchers.as_slice() else {
                return Err("unsupported Cloudflare matcher count".into());
            };
            if m.r#type != "literal" || m.field.as_deref() != Some("to") {
                return Err("unsupported Cloudflare matcher".into());
            }
            let address = m
                .value
                .as_deref()
                .ok_or("missing Cloudflare address")?
                .to_ascii_lowercase();
            if !address.ends_with(&format!("@{}", z.name)) {
                return Err("expected exact zone address".into());
            }
            let mailboxes = r.forward(&s)?;
            if !ids.insert(id(&r.id)?.to_owned())
                || s.aliases
                    .insert(
                        address,
                        Alias {
                            id: r.id,
                            enabled: r.enabled,
                            description: r.name.unwrap_or_default(),
                            mailboxes,
                        },
                    )
                    .is_some()
            {
                return Err("duplicate Cloudflare rule".into());
            }
        }
        Ok(s)
    }
}
impl Writer for Cloudflare {}
