//! Stalwart management objects only. Never request credentials or message data.
use crate::http::{self, Http};
use mailops_core::provider::{Support::*, *};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const CAPS: Capabilities = Capabilities {
    verification: Unsupported,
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
pub fn endpoint(base: Option<&str>) -> Result<String> {
    http::endpoint(base.ok_or("set base_url to the Stalwart server origin")?)
}
pub struct Stalwart(Http);
#[derive(Deserialize)]
struct Response {
    #[serde(rename = "methodResponses")]
    responses: Vec<(String, Value, String)>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Query {
    ids: Vec<String>,
    position: usize,
    total: usize,
    query_state: String,
}
#[derive(Deserialize)]
struct Objects {
    list: Vec<Value>,
    state: String,
    #[serde(rename = "notFound")]
    not_found: Vec<String>,
}
#[derive(Deserialize)]
struct Zone {
    id: String,
    name: String,
    #[serde(rename = "catchAllAddress")]
    catch_all: Option<String>,
}
#[derive(Deserialize)]
struct User {
    id: String,
    #[serde(rename = "emailAddress")]
    email: String,
    aliases: Map<Entry>,
}
#[derive(Deserialize)]
struct Entry {
    enable: bool,
    name: String,
    #[serde(rename = "domainId")]
    domain_id: String,
    description: Option<String>,
}

fn decode<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| "invalid Stalwart object".into())
}
impl Stalwart {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        Ok(Self(Http::new(endpoint(base)?, key)?))
    }
    async fn call<T: DeserializeOwned>(&self, method: &str, args: Value) -> Result<T> {
        let body = json!({"using":["urn:ietf:params:jmap:core","urn:stalwart:jmap"],"methodCalls":[[method,args,"m"]]});
        let r: Response = self.0.read("/jmap/", Some(&body)).await?;
        let [(name, data, tag)] = r.responses.as_slice() else {
            return Err("unexpected Stalwart response count".into());
        };
        if name != method || tag != "m" {
            return Err(format!(
                "Stalwart {method} failed; check permissions and server version"
            ));
        }
        decode(data.clone())
    }
    async fn objects(&self, kind: &str, properties: &[&str]) -> Result<Vec<Value>> {
        let mut seen = BTreeSet::new();
        let mut rows = Vec::new();
        let mut expected = None;
        let mut state = None;
        for _ in 0..10000 {
            let q: Query = self
                .call(
                    &format!("x:{kind}/query"),
                    json!({"position":rows.len(),"limit":100,"calculateTotal":true}),
                )
                .await?;
            if q.position != rows.len()
                || expected.get_or_insert((q.total, q.query_state.clone()))
                    != &(q.total, q.query_state)
                || q.ids.len() > 100
                || rows.len() + q.ids.len() > q.total
            {
                return Err("inconsistent Stalwart query".into());
            }
            if q.ids.is_empty() {
                if rows.len() == q.total {
                    return Ok(rows);
                }
                break;
            }
            for id in &q.ids {
                if id.is_empty() || !seen.insert(id.clone()) {
                    return Err("duplicate Stalwart identifier".into());
                }
            }
            let result: Objects = self
                .call(
                    &format!("x:{kind}/get"),
                    json!({"ids":q.ids,"properties":properties}),
                )
                .await?;
            if !result.not_found.is_empty()
                || state.get_or_insert(result.state.clone()) != &result.state
            {
                return Err("Stalwart inventory changed".into());
            }
            let mut remaining: BTreeSet<_> = q.ids.into_iter().collect();
            for row in result.list {
                if !row["id"].as_str().is_some_and(|id| remaining.remove(id)) {
                    return Err("unexpected Stalwart object".into());
                }
                rows.push(row);
            }
            if !remaining.is_empty() {
                break;
            }
            if rows.len() == q.total {
                return Ok(rows);
            }
        }
        Err("incomplete Stalwart inventory".into())
    }
}
impl Provider for Stalwart {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        let mut names = Map::new();
        for row in self
            .objects("Domain", &["id", "name", "catchAllAddress"])
            .await?
        {
            let z: Zone = decode(row)?;
            let name = z.name.to_ascii_lowercase();
            names.insert(z.id.clone(), name.clone());
            if s.domains
                .insert(
                    name,
                    Domain {
                        id: z.id,
                        verified: false,
                        catch_all: z.catch_all.is_some(),
                        mailboxes: z
                            .catch_all
                            .into_iter()
                            .map(|m| m.to_ascii_lowercase())
                            .collect(),
                    },
                )
                .is_some()
            {
                return Err("duplicate Stalwart domain".into());
            }
        }
        for row in self
            .objects("Account", &["id", "@type", "emailAddress", "aliases"])
            .await?
        {
            match row["@type"].as_str() {
                Some("Group" | "Resource") => continue,
                Some("User") => (),
                _ => return Err("unknown Stalwart account type".into()),
            }
            let user: User = decode(row)?;
            let address = user.email.to_ascii_lowercase();
            if s.mailboxes
                .insert(
                    address.clone(),
                    Mailbox {
                        id: user.id.clone(),
                        verified: false,
                    },
                )
                .is_some()
            {
                return Err("duplicate Stalwart mailbox".into());
            }
            for (key, a) in user.aliases {
                let domain = names
                    .get(&a.domain_id)
                    .ok_or("unknown Stalwart alias domain")?;
                let alias = format!("{}@{domain}", a.name.to_ascii_lowercase());
                if key.is_empty()
                    || s.aliases
                        .insert(
                            alias,
                            Alias {
                                id: format!("{}:{key}", user.id),
                                enabled: a.enable,
                                mailboxes: vec![address.clone()],
                                description: a.description.unwrap_or_default(),
                            },
                        )
                        .is_some()
                {
                    return Err("ambiguous Stalwart alias".into());
                }
            }
        }
        // Keep the presence of external catch-alls. Never manufacture mailbox identities.
        for z in s.domains.values_mut() {
            z.mailboxes.retain(|m| s.mailboxes.contains_key(m))
        }
        Ok(s)
    }
}
impl Writer for Stalwart {}
