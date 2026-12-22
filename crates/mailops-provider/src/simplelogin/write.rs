use super::*;
use serde_json::{Value, json};
#[derive(Deserialize)]
struct Options {
    can_create: bool,
    suffixes: Vec<Suffix>,
}
#[derive(Deserialize)]
struct Suffix {
    suffix: String,
    signed_suffix: String,
    is_custom: bool,
}

impl SimpleLogin {
    async fn suffix(&self, address: &str) -> Result<String> {
        let (prefix, domain) = address.split_once('@').ok_or("invalid alias")?;
        if !prefix
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-_".contains(&c))
        {
            return Err("refusing prefix subject to provider normalization".into());
        }
        let options: Options = self.get("v5/alias/options").await?;
        if !options.can_create {
            return Err("provider does not allow alias creation on this account".into());
        }
        options
            .suffixes
            .into_iter()
            .find(|s| {
                s.is_custom && s.suffix == format!("@{domain}") && !s.signed_suffix.is_empty()
            })
            .map(|s| s.signed_suffix)
            .ok_or_else(|| "no exact custom-domain suffix available".into())
    }
    async fn read_alias(&self, id: &str, address: &str, s: &Snapshot) -> Result<Alias> {
        let alias: RemoteAlias = self.get(&format!("aliases/{id}")).await?;
        if !alias.email.eq_ignore_ascii_case(address) {
            return Err("alias identity changed".into());
        }
        alias.normalize(&s.mailboxes)
    }
}
fn ids(s: &Snapshot, addresses: &[String]) -> Result<Vec<u64>> {
    if addresses.is_empty() {
        return Err("empty routing".into());
    }
    addresses
        .iter()
        .map(|a| {
            s.mailboxes
                .get(a)
                .filter(|m| m.verified)
                .and_then(|m| m.id.parse().ok())
                .ok_or_else(|| "missing verified mailbox".into())
        })
        .collect()
}
impl Writer for SimpleLogin {
    async fn preflight(&self, a: &Action) -> Result<()> {
        if matches!(a.change, Change::Create { .. }) {
            self.suffix(&a.resource).await?;
        }
        Ok(())
    }
    async fn execute(&self, a: &Action, s: &Snapshot) -> Result<Option<String>> {
        match &a.change {
            Change::Create { after } => {
                let signed = self.suffix(&a.resource).await?;
                let body = json!({"alias_prefix":a.resource.split_once('@').unwrap().0,"signed_suffix":signed,"mailbox_ids":ids(s,&after.mailboxes)?,"note":after.description});
                let alias: RemoteAlias = self
                    .request(Method::POST, "v3/alias/custom/new", Some(body))
                    .await?
                    .json()
                    .await
                    .map_err(|_| "invalid create response")?;
                if alias.email != a.resource {
                    return Err("unexpected created address".into());
                }
                return Ok(Some(alias.id.to_string()));
            }
            Change::Update { before, after } => {
                let mut data = json!({});
                if before.description != after.description {
                    data["note"] = Value::String(after.description.clone())
                }
                if before.mailboxes != after.mailboxes {
                    data["mailbox_ids"] = json!(ids(s, &after.mailboxes)?)
                }
                self.request(Method::PATCH, &format!("aliases/{}", before.id), Some(data))
                    .await?;
            }
            Change::ConfigureDomain { before, after } => {
                let mut data = json!({});
                if before.catch_all != after.catch_all {
                    data["catch_all"] = json!(after.catch_all)
                }
                if before.mailboxes != after.mailboxes {
                    data["mailbox_ids"] = json!(ids(s, &after.mailboxes)?)
                }
                self.request(
                    Method::PATCH,
                    &format!("custom_domains/{}", before.id),
                    Some(data),
                )
                .await?;
            }
            Change::Toggle { before, after } => {
                let now = self.read_alias(&before.id, &a.resource, s).await?;
                if now == *after {
                    return Ok(None);
                }
                if now != *before {
                    return Err("alias changed before toggle".into());
                }
                let result = self
                    .request(Method::POST, &format!("aliases/{}/toggle", before.id), None)
                    .await;
                // A timeout or lost response can still mean success. Never replay the POST.
                let observed = self.read_alias(&before.id, &a.resource, s).await?;
                if observed != *after {
                    result?;
                    return Err("toggle result unconfirmed".into());
                }
            }
        }
        Ok(None)
    }
}
