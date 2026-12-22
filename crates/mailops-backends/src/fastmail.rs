use super::*;
use http::Http;
use serde::Deserialize;
use serde_json::{Value, json};
const CAP: &str = "https://www.fastmail.com/dev/maskedemail";
pub const CAPS: Capabilities = Capabilities {
    read_only_identities: Some(IdentityScope::MaskedEmail),
    ..INSPECTION
};
pub fn endpoint(base: Option<&str>) -> Result<String> {
    http::endpoint(base.unwrap_or("https://api.fastmail.com"))
}
pub struct Fastmail {
    http: Http,
    root: String,
}
impl Fastmail {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        let root = endpoint(base)?;
        Ok(Self {
            http: Http::new(root.clone(), key)?,
            root,
        })
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    api_url: String,
    primary_accounts: Map<String>,
    accounts: Map<AccountInfo>,
}
#[derive(Deserialize)]
struct AccountInfo {
    #[serde(rename = "accountCapabilities")]
    caps: Map<Value>,
}
#[derive(Deserialize)]
struct Response {
    #[serde(rename = "methodResponses")]
    calls: Vec<(String, Value, String)>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Data {
    account_id: String,
    list: Vec<Masked>,
    not_found: Vec<String>,
}
#[derive(Deserialize)]
struct Masked {
    id: String,
    email: String,
    state: MaskState,
    description: Option<String>,
}
impl Provider for Fastmail {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let session: Session = self.http.read("/jmap/session", None).await?;
        let ids: Vec<_> = session
            .accounts
            .iter()
            .filter(|(_, v)| v.caps.contains_key(CAP))
            .map(|(id, _)| id)
            .collect();
        let account = match session.primary_accounts.get(CAP) {
            Some(id) if ids.contains(&id) => id,
            None if ids.len() == 1 => ids[0],
            _ => return Err("missing or ambiguous Masked Email account".into()),
        };
        let path = session
            .api_url
            .strip_prefix(&self.root)
            .filter(|s| s.starts_with('/') && !s.contains(['?', '#']))
            .ok_or("unexpected JMAP API origin")?;
        let body = json!({"using":["urn:ietf:params:jmap:core",CAP],"methodCalls":[["MaskedEmail/get",{"accountId":account,"ids":null,"properties":["id","email","state","description"]},"m"]]});
        let mut r: Response = self.http.read(path, Some(&body)).await?;
        let (method, data, tag) = r.calls.pop().ok_or("missing JMAP response")?;
        if method != "MaskedEmail/get" || tag != "m" || !r.calls.is_empty() {
            return Err("Masked Email lookup failed".into());
        }
        let data: Data =
            serde_json::from_value(data).map_err(|_| "invalid Masked Email response")?;
        if &data.account_id != account || !data.not_found.is_empty() {
            return Err("incomplete Masked Email response".into());
        }
        let mut s = Snapshot::default();
        let mut ids = std::collections::BTreeSet::new();
        for row in data.list {
            if row.id.is_empty() || !ids.insert(row.id) {
                return Err("invalid Masked Email ID".into());
            }
            s.identities.push(Identity::MaskedEmail {
                address: row.email.to_ascii_lowercase(),
                state: row.state,
                description: row.description.unwrap_or_default(),
            });
        }
        checked(s)
    }
}
impl Writer for Fastmail {}
