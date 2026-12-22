use Support::*;
use mailops_provider::*;
use reqwest::{Client, Method, Url, header::HeaderValue};
use serde::{Deserialize, de::DeserializeOwned};
use std::time::Duration;

pub const CAPS: Capabilities = Capabilities {
    alias_create: Native,
    disabled_create: Unsupported,
    routing: Native,
    description: Native,
    enabled: Native,
    domains: ExternalVerification,
    mailboxes: ReadOnly,
    catch_all: Native,
    domain_routing: Native,
    deletion: Unsupported,
};
pub fn endpoint(base: Option<&str>) -> Result<String> {
    let s = base.unwrap_or("https://app.simplelogin.io");
    let u = Url::parse(s).map_err(|_| "invalid base URL")?;
    if !(u.scheme() == "https" || u.scheme() == "http" && u.host_str() == Some("127.0.0.1"))
        || u.host().is_none()
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err("expected HTTPS base URL without user info, query or fragment".into());
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}
pub struct SimpleLogin {
    client: Client,
    base: String,
    key: HeaderValue,
}
#[derive(Deserialize)]
struct Address {
    id: u64,
    email: String,
}
#[derive(Deserialize)]
struct RemoteAlias {
    id: u64,
    email: String,
    enabled: bool,
    note: Option<String>,
    mailboxes: Vec<Address>,
}
#[derive(Deserialize)]
struct Page {
    aliases: Vec<RemoteAlias>,
}
#[derive(Deserialize)]
struct RemoteDomain {
    id: u64,
    domain_name: String,
    is_verified: bool,
    catch_all: bool,
    mailboxes: Vec<Address>,
}
#[derive(Deserialize)]
struct RemoteMailbox {
    id: u64,
    email: String,
    verified: bool,
}
#[derive(Deserialize)]
struct Boxes {
    mailboxes: Vec<RemoteMailbox>,
}
fn routes(items: Vec<Address>, boxes: &Map<Mailbox>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for a in items {
        let name = a.email.to_ascii_lowercase();
        if !boxes.get(&name).is_some_and(|b| b.id == a.id.to_string()) || out.contains(&name) {
            return Err("inconsistent remote mailbox association".into());
        }
        out.push(name);
    }
    out.sort();
    Ok(out)
}
impl RemoteAlias {
    fn normalize(self, boxes: &Map<Mailbox>) -> Result<Alias> {
        Ok(Alias {
            id: self.id.to_string(),
            description: self.note.unwrap_or_default(),
            enabled: self.enabled,
            mailboxes: routes(self.mailboxes, boxes)?,
        })
    }
}
impl SimpleLogin {
    pub fn new(base: Option<&str>, token: &str) -> Result<Self> {
        if token.trim().is_empty() {
            return Err("missing API key".into());
        }
        let mut key = HeaderValue::from_str(token).map_err(|_| "invalid API key")?;
        key.set_sensitive(true);
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| "failed to initialize HTTP client")?;
        Ok(Self {
            base: endpoint(base)?,
            client,
            key,
        })
    }
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<reqwest::Response> {
        let mut req = self
            .client
            .request(method, format!("{}/api/{path}", self.base))
            .header("Authentication", self.key.clone());
        if let Some(data) = body {
            req = req.json(&data)
        }
        let response = req.send().await.map_err(|_| "provider transport error")?;
        match response.status().as_u16() {
            200..=299 => Ok(response),
            401 | 403 => Err("provider authentication or permission denied".into()),
            429 => Err(format!(
                "provider rate limited (429), retry after {} seconds",
                response
                    .headers()
                    .get("retry-after")
                    .and_then(|h| h.to_str().ok()?.parse::<u64>().ok())
                    .unwrap_or(60)
            )),
            code => Err(format!("provider returned HTTP {code}")),
        }
    }
    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.request(Method::GET, path, None)
            .await?
            .json()
            .await
            .map_err(|_| "invalid provider response".into())
    }
}
impl Provider for SimpleLogin {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        for m in self.get::<Boxes>("v2/mailboxes").await?.mailboxes {
            if s.mailboxes
                .insert(
                    m.email.to_ascii_lowercase(),
                    Mailbox {
                        id: m.id.to_string(),
                        verified: m.verified,
                    },
                )
                .is_some()
            {
                return Err("duplicate mailbox".into());
            }
        }
        for d in self.get::<Vec<RemoteDomain>>("custom_domains").await? {
            let domain = Domain {
                id: d.id.to_string(),
                verified: d.is_verified,
                catch_all: d.catch_all,
                mailboxes: routes(d.mailboxes, &s.mailboxes)?,
            };
            if s.domains
                .insert(d.domain_name.to_ascii_lowercase(), domain)
                .is_some()
            {
                return Err("duplicate domain".into());
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        for page in 0..10000 {
            let data: Page = self.get(&format!("v2/aliases?page_id={page}")).await?;
            if data.aliases.is_empty() {
                return Ok(s);
            }
            for a in data.aliases {
                if !ids.insert(a.id)
                    || s.aliases
                        .insert(a.email.to_ascii_lowercase(), a.normalize(&s.mailboxes)?)
                        .is_some()
                {
                    return Err("inconsistent alias pagination".into());
                }
            }
        }
        Err("alias pagination limit exceeded".into())
    }
}

mod write;
