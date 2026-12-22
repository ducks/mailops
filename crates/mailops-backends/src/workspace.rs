use super::*;
use serde::Deserialize;
use std::collections::BTreeSet;

pub use directory::CAPS;
pub fn endpoint(base: Option<&str>) -> Result<String> {
    http::endpoint(base.unwrap_or("https://admin.googleapis.com"))
}
pub struct Workspace(http::Http);
impl Workspace {
    pub fn new(base: Option<&str>, key: &str) -> Result<Self> {
        Ok(Self(http::Http::new(endpoint(base)?, key)?))
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    kind: String,
    #[serde(default)]
    users: Vec<User>,
    next_page_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    id: String,
    primary_email: String,
    suspended: bool,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    non_editable_aliases: Vec<String>,
}
impl Provider for Workspace {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        let mut s = Snapshot::default();
        let mut tokens = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut next: Option<String> = None;
        for _ in 0..10000 {
            let mut path="/admin/directory/v1/users?customer=my_customer&maxResults=500&projection=full&fields=kind,nextPageToken,users(id,primaryEmail,suspended,aliases,nonEditableAliases)".to_owned();
            if let Some(token) = next.take() {
                let mut url = reqwest::Url::parse("https://localhost/").unwrap();
                url.query_pairs_mut().append_pair("pageToken", &token);
                path.push('&');
                path.push_str(url.query().unwrap());
            }
            let page: Page = self.0.read(&path, None).await?;
            if page.kind != "admin#directory#users" {
                return Err("invalid Google directory response".into());
            }
            for u in page.users {
                if !ids.insert(u.id.clone()) {
                    return Err("duplicate Workspace user".into());
                }
                directory::user(
                    &mut s,
                    u.id,
                    u.primary_email,
                    !u.suspended,
                    u.aliases.into_iter().chain(u.non_editable_aliases),
                )?
            }
            let Some(token) = page.next_page_token else {
                return checked(s);
            };
            if token.is_empty() || !tokens.insert(token.clone()) {
                return Err("invalid Workspace pagination".into());
            }
            next = Some(token);
        }
        Err("incomplete Workspace inventory".into())
    }
}
impl Writer for Workspace {}
