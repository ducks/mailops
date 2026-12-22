//! Proton organization provisioning. SCIM usernames do not imply a mailbox.
use super::*;
use serde::Deserialize;
use std::collections::BTreeSet;

pub const CAPS: Capabilities = Capabilities {
    read_only_identities: Some(IdentityScope::Directory),
    ..INSPECTION
};
pub fn endpoint(base: Option<&str>) -> Result<String> {
    let msg = "set base_url to https://scim.proton.me/<tenant>/v2";
    let root = http::endpoint(base.ok_or(msg)?)?;
    let url = reqwest::Url::parse(&root).map_err(|_| msg)?;
    let mut parts = url.path().split('/');
    if !matches!((parts.next(),parts.next(),parts.next(),parts.next()),(Some(""),Some(tenant),Some("v2"),None) if !tenant.is_empty())
    {
        return Err(msg.into());
    }
    Ok(root)
}
pub struct Proton(http::Http);
impl Proton {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        Ok(Self(http::Http::new(endpoint(base)?, key)?.scim()))
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    total_results: usize,
    start_index: usize,
    items_per_page: usize,
    #[serde(rename = "Resources")]
    users: Vec<User>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    id: String,
    user_name: String,
    active: bool,
}
impl Provider for Proton {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        let mut expected = None;
        let mut ids = BTreeSet::new();
        for _ in 0..10000 {
            let start = s.identities.len() + 1;
            let page: Page = self
                .0
                .read(&format!("/Users?startIndex={start}&count=100"), None)
                .await?;
            if page.start_index != start
                || page.items_per_page != page.users.len()
                || *expected.get_or_insert(page.total_results) != page.total_results
            {
                return Err("inconsistent SCIM pagination".into());
            }
            for user in page.users {
                if user.id.is_empty() || !ids.insert(user.id) {
                    return Err("duplicate SCIM identity".into());
                }
                s.identities.push(Identity::DirectoryUser {
                    address: user.user_name.to_ascii_lowercase(),
                    active: user.active,
                });
            }
            if s.identities.len() == page.total_results {
                return checked(s);
            }
            if page.items_per_page == 0 || s.identities.len() > page.total_results {
                break;
            }
        }
        Err("incomplete SCIM inventory".into())
    }
}
impl Writer for Proton {}
