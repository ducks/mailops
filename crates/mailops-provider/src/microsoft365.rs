use super::*;
pub use directory::CAPS;
use serde::Deserialize;
use std::collections::BTreeSet;
pub fn endpoint(base: Option<&str>) -> Result<String> {
    http::endpoint(base.unwrap_or("https://graph.microsoft.com"))
}
pub struct Microsoft365 {
    http: http::Http,
    root: String,
}
impl Microsoft365 {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        let root = endpoint(base)?;
        Ok(Self {
            http: http::Http::new(root.clone(), key)?,
            root,
        })
    }
}
#[derive(Deserialize)]
struct Page {
    value: Vec<User>,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    id: String,
    account_enabled: bool,
    proxy_addresses: Vec<String>,
}
impl Provider for Microsoft365 {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        let mut path = "/v1.0/users?$select=id,accountEnabled,proxyAddresses&$top=100".to_owned();
        let mut seen = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for _ in 0..10000 {
            if !seen.insert(path.clone()) {
                return Err("repeated Graph page".into());
            }
            let page: Page = self.http.read(&path, None).await?;
            for u in page.value {
                if !ids.insert(u.id.clone()) {
                    return Err("duplicate Graph user".into());
                }
                let mut primary = None;
                let mut aliases = Vec::new();
                for proxy in u.proxy_addresses {
                    if let Some(address) = proxy.strip_prefix("SMTP:") {
                        if primary.replace(address.trim().to_owned()).is_some() {
                            return Err("multiple primary SMTP addresses".into());
                        }
                    } else if let Some(address) = proxy.strip_prefix("smtp:") {
                        aliases.push(address.trim().to_owned())
                    } else if proxy.to_ascii_lowercase().starts_with("smtp:") {
                        return Err("ambiguous SMTP proxy type".into());
                    }
                }
                if let Some(address) = primary {
                    directory::user(&mut s, u.id, address, u.account_enabled, aliases)?
                } else if !aliases.is_empty() {
                    return Err("missing primary SMTP address".into());
                }
            }
            let Some(next) = page.next else {
                return checked(s);
            };
            path = next
                .strip_prefix(&self.root)
                .filter(|p| p.starts_with("/v1.0/users?") && !p.contains('#'))
                .ok_or("unexpected Graph continuation URL")?
                .into();
        }
        Err("incomplete Graph inventory".into())
    }
}
impl Writer for Microsoft365 {}
