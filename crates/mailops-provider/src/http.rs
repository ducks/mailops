//! Bearer-token transport. Never follow redirects or expose response text in errors.
use mailops_core::provider::Result;
use reqwest::{
    Client, Method,
    header::{ACCEPT, AUTHORIZATION, HeaderValue},
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::Duration;

pub fn endpoint(s: &str) -> Result<String> {
    let u = reqwest::Url::parse(s).map_err(|_| "invalid base URL")?;
    if !(u.scheme() == "https" || u.scheme() == "http" && u.host_str() == Some("127.0.0.1"))
        || u.host().is_none()
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err("expected HTTPS base URL without user info, query or fragment".into());
    }
    Ok(u.as_str().trim_end_matches('/').into())
}
pub struct Http {
    base: String,
    client: Client,
    auth: HeaderValue,
    accept: HeaderValue,
}
impl Http {
    pub fn new(base: String, key: &str) -> Result<Self> {
        if key.trim().is_empty() {
            return Err("empty provider token".into());
        }
        let mut auth = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| "invalid provider token")?;
        auth.set_sensitive(true);
        Ok(Self {
            base: endpoint(&base)?,
            auth,
            accept: HeaderValue::from_static("application/json"),
            client: Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .build()
                .map_err(|_| "cannot build HTTP client")?,
        })
    }
    pub(crate) fn with_parameter(&self, path: &str, key: &str, value: &str) -> Result<String> {
        let mut url = reqwest::Url::parse(&format!("{}{path}", self.base))
            .map_err(|_| "invalid request URL")?;
        url.query_pairs_mut().append_pair(key, value);
        url.as_str()
            .strip_prefix(&self.base)
            .map(str::to_owned)
            .ok_or_else(|| "unexpected request URL".into())
    }
    pub fn scim(mut self) -> Self {
        self.accept = HeaderValue::from_static("application/scim+json");
        self
    }
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        data: Option<&Value>,
    ) -> Result<reqwest::Response> {
        let mut r = self
            .client
            .request(method, format!("{}{path}", self.base))
            .header(AUTHORIZATION, self.auth.clone())
            .header(ACCEPT, self.accept.clone());
        if let Some(body) = data {
            r = r.json(body)
        }
        let response = r.send().await.map_err(|_| "provider request failed")?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("provider HTTP error {}", status.as_u16()));
        }
        Ok(response)
    }
    pub async fn read<T: DeserializeOwned>(&self, path: &str, query: Option<&Value>) -> Result<T> {
        self.request(
            if query.is_some() {
                Method::POST
            } else {
                Method::GET
            },
            path,
            query,
        )
        .await?
        .json()
        .await
        .map_err(|_| "invalid provider response".into())
    }
}
