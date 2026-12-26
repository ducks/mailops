use Support::*;
use mailops_core::provider::*;
use reqwest::{Client, Method, Url, header::HeaderValue};
use serde::{Deserialize, de::DeserializeOwned};
use std::time::Duration;

pub const CAPS: Capabilities = Capabilities {
    verification: ReadOnly,
    read_only_identities: None,
    senders: None,
    alias_activity: ReadOnly,
    alias_create: Native,
    disabled_create: Unsupported,
    routing: Native,
    combined_alias_update: true,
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
struct Page<T> {
    aliases: Vec<T>,
}
#[derive(Deserialize)]
struct RemoteActivity {
    id: u64,
    email: String,
    enabled: bool,
    creation_timestamp: u64,
    // Null means no recorded event. A missing field means the server did
    // not supply activity data, so we cannot rank the alias.
    #[serde(deserialize_with = "Option::deserialize")]
    latest_activity: Option<LatestEvent>,
}
#[derive(Deserialize)]
struct LatestEvent {
    timestamp: u64,
}
// The handler wraps the list, while the API reference shows a bare array.
// Never interpret an unknown response as an empty inventory.
#[derive(Deserialize)]
#[serde(untagged)]
enum Domains {
    Wrapped { custom_domains: Vec<RemoteDomain> },
    Bare(Vec<RemoteDomain>),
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
        self.send(method, path, body, &[]).await
    }

    // Discovery may need to fall back to the authoritative list when an
    // optional endpoint or a previously adopted alias is unavailable.
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
        allowed: &[u16],
    ) -> Result<reqwest::Response> {
        let mut retried = false;
        loop {
            let mut req = self
                .client
                .request(method.clone(), format!("{}/api/{path}", self.base))
                .header("Authentication", self.key.clone());
            if let Some(data) = &body {
                req = req.json(data);
            }
            let response = req.send().await.map_err(|_| "provider transport error")?;
            match response.status().as_u16() {
                200..=299 => return Ok(response),
                401 | 403 => return Err("provider authentication or permission denied".into()),
                429 => {
                    let seconds = retry_delay(response.headers(), std::time::SystemTime::now());
                    if method != Method::GET || retried || seconds > 60 {
                        return Err(format!(
                            "provider rate limited (429), retry after {seconds} seconds"
                        ));
                    }
                    drop(response);
                    tracing::warn!(
                        "SimpleLogin rate limited a read (429). Retrying in {seconds} seconds"
                    );
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    retried = true;
                }
                code if allowed.contains(&code) => return Ok(response),
                code => return Err(format!("provider returned HTTP {code}")),
            }
        }
    }
    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self.request(Method::GET, path, None).await?;
        Self::decode(path, response).await
    }
    async fn decode<T: DeserializeOwned>(path: &str, response: reqwest::Response) -> Result<T> {
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|_| format!("GET /api/{path} (HTTP {status}): response read failed"))?;
        // Serde error text can contain input values. Expose only the error class.
        serde_json::from_slice(&bytes).map_err(|err| {
            use serde_json::error::Category;
            let reason = match err.classify() {
                Category::Data => "unexpected JSON structure",
                Category::Eof => "empty or truncated JSON",
                Category::Syntax => "invalid JSON",
                Category::Io => "response read failed",
            };
            format!("GET /api/{path} (HTTP {status}): {reason}")
        })
    }
    async fn inventory(&self) -> Result<Snapshot> {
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
        let (Domains::Wrapped {
            custom_domains: domains,
        }
        | Domains::Bare(domains)) = self.get::<Domains>("custom_domains").await?;
        for d in domains {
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
        Ok(s)
    }
    async fn paginated(&self, mut s: Snapshot) -> Result<Snapshot> {
        s.aliases = self
            .alias_pages(|a: RemoteAlias| {
                Ok((
                    a.id,
                    a.email.to_ascii_lowercase(),
                    a.normalize(&s.mailboxes)?,
                ))
            })
            .await?;
        Ok(s)
    }

    async fn alias_pages<T: DeserializeOwned, U>(
        &self,
        normalize: impl Fn(T) -> Result<(u64, String, U)>,
    ) -> Result<Map<U>> {
        let mut ids = std::collections::BTreeSet::new();
        let mut aliases = Map::new();
        for page in 0..10000 {
            let data: Page<T> = self.get(&format!("v2/aliases?page_id={page}")).await?;
            if data.aliases.is_empty() {
                return Ok(aliases);
            }
            for a in data.aliases {
                let (id, address, record) = normalize(a)?;
                if !ids.insert(id) || aliases.insert(address, record).is_some() {
                    return Err("inconsistent alias pagination".into());
                }
            }
        }
        Err("alias pagination limit exceeded".into())
    }
}

fn retry_delay(headers: &reqwest::header::HeaderMap, now: std::time::SystemTime) -> u64 {
    let Some(raw) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
    else {
        return 60;
    };
    if let Ok(seconds) = raw.parse::<u64>() {
        return seconds.max(1);
    }
    let Ok(date) = httpdate::parse_http_date(raw) else {
        return 60;
    };
    let wait = date.duration_since(now).unwrap_or_default();
    (wait.as_secs() + u64::from(wait.subsec_nanos() != 0)).max(1)
}

impl Provider for SimpleLogin {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }

    async fn alias_activity(&self) -> Result<Map<AliasActivity>> {
        self.alias_pages(|a: RemoteActivity| {
            let activity = AliasActivity {
                enabled: a.enabled,
                created_at: a.creation_timestamp,
                last_activity: a.latest_activity.map(|event| event.timestamp),
            };
            Ok((a.id, a.email.to_ascii_lowercase(), activity))
        })
        .await
    }

    async fn lookup_id(&self, resource: &str) -> Result<Option<String>> {
        if !resource.contains('@') {
            let (Domains::Wrapped {
                custom_domains: domains,
            }
            | Domains::Bare(domains)) = self.get::<Domains>("custom_domains").await?;
            let mut found = domains
                .into_iter()
                .filter(|d| d.domain_name.eq_ignore_ascii_case(resource));
            let id = found.next().map(|d| d.id.to_string());
            if found.next().is_some() {
                return Err("duplicate domain".into());
            }
            return Ok(id);
        }
        // Search can match notes and substrings too. Only adopt an exact address.
        // If a proxy rejects the GET body or the match is outside the first
        // page, fall back to the authoritative listing.
        let path = "v2/aliases?page_id=0";
        let response = self
            .send(
                Method::GET,
                path,
                Some(serde_json::json!({"query":resource})),
                &[400, 405, 415],
            )
            .await?;
        if response.status().is_success() {
            let page: Page<RemoteAlias> = Self::decode(path, response).await?;
            let mut matches = page
                .aliases
                .iter()
                .filter(|a| a.email.eq_ignore_ascii_case(resource));
            if let Some(a) = matches.next() {
                if matches.next().is_some() {
                    return Err("duplicate alias".into());
                }
                return Ok(Some(a.id.to_string()));
            }
        }
        let ids = self
            .alias_pages(|a: RemoteAlias| {
                Ok((a.id, a.email.to_ascii_lowercase(), a.id.to_string()))
            })
            .await?;
        Ok(ids.get(resource).cloned())
    }

    async fn review(&self, managed: &Map<String>, declared: usize) -> Result<Snapshot> {
        // For small accounts and dense ownership the full listing is as cheap
        // as the export plus one detail request per managed ID.
        if declared <= 20 || managed.len() >= declared.div_ceil(20) {
            return self.observe().await;
        }
        self.discover(managed).await
    }

    async fn refresh(&self, expected: &Snapshot) -> Result<Snapshot> {
        if expected.aliases.values().all(|a| !a.id.is_empty()) {
            return self.observe().await;
        }
        let ids = expected
            .aliases
            .iter()
            .filter(|(_, a)| !a.id.is_empty())
            .map(|(key, a)| (key.clone(), a.id.clone()))
            .collect();
        let mut current = self.discover(&ids).await?;
        // A fallback listing can supply extra IDs, e.g. when a newly
        // created alias crosses the paging threshold. Compare the same fields
        // as the approved snapshot, retaining every previously bound ID.
        for (address, alias) in &mut current.aliases {
            if expected
                .aliases
                .get(address)
                .is_some_and(|a| a.id.is_empty())
            {
                alias.id.clear();
            }
        }
        Ok(current)
    }

    async fn observe(&self) -> Result<Snapshot> {
        self.paginated(self.inventory().await?).await
    }

    async fn discover(&self, managed_aliases: &Map<String>) -> Result<Snapshot> {
        self.export_inventory(managed_aliases).await
    }
}

mod export;
mod write;

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, RETRY_AFTER};
    #[test]
    fn retry_after_supports_dates_and_missing_headers() {
        let now = std::time::UNIX_EPOCH + Duration::from_millis(500);
        let mut headers = HeaderMap::new();
        assert_eq!(retry_delay(&headers, now), 60);
        for (value, expected) in [
            ("Thu, 01 Jan 1970 00:00:12 GMT", 12),
            ("invalid", 60),
            ("0", 1),
            ("180", 180),
        ] {
            headers.insert(RETRY_AFTER, value.parse().unwrap());
            assert_eq!(retry_delay(&headers, now), expected);
        }
    }
}
