//! Register each backend once. Forward optimized inventory methods as well as writes.
use mailops_core::Account;
use mailops_provider::*;

mod addyio;
mod cloudflare;
pub mod http;
mod stalwart;
use mailops_simplelogin as simplelogin;

macro_rules! backends {
    ($($module:ident => $ty:ident, $key:literal, $warning:literal;)+) => {
        pub enum Backend { $($ty($module::$ty)),+ }

        pub fn providers() -> Map<Capabilities> {
            Map::from([$((stringify!($module).into(), $module::CAPS)),+])
        }
        pub fn defaults(kind: &str) -> Result<(&'static str,&'static str)> {
            match kind {
                $(stringify!($module) => Ok(($key, $warning)),)+
                _ => Err("unsupported provider type".into()),
            }
        }
        pub fn resolve(a: &Account) -> Result<Capabilities> {
            match a.kind.as_str() {
                $(stringify!($module) => {
                    $module::endpoint(a.base_url.as_deref())?;
                    Ok($module::CAPS)
                },)+
                _ => Err("unsupported provider type".into()),
            }
        }
        pub fn client(a: &Account) -> Result<Backend> {
            resolve(a)?;
            let key = std::env::var(&a.api_key_env).map_err(|_| format!("set {}", a.api_key_env))?;
            match a.kind.as_str() {
                $(stringify!($module) => $module::$ty::new(a.base_url.as_deref(), &key).map(Backend::$ty),)+
                _ => Err("unsupported provider type".into()),
            }
        }
        impl Provider for Backend {
            fn capabilities(&self) -> Capabilities {
                match self { $(Self::$ty(p) => p.capabilities()),+ }
            }
            async fn observe(&self) -> Result<Snapshot> {
                match self { $(Self::$ty(p) => p.observe().await),+ }
            }
            async fn alias_activity(&self) -> Result<Map<AliasActivity>> {
                match self { $(Self::$ty(p) => p.alias_activity().await),+ }
            }
            async fn lookup_id(&self, resource:&str) -> Result<Option<String>> {
                match self { $(Self::$ty(p) => p.lookup_id(resource).await),+ }
            }
            async fn review(&self, managed:&Map<String>, declared:usize) -> Result<Snapshot> {
                match self { $(Self::$ty(p) => p.review(managed,declared).await),+ }
            }
            async fn refresh(&self, expected:&Snapshot) -> Result<Snapshot> {
                match self { $(Self::$ty(p) => p.refresh(expected).await),+ }
            }
            async fn discover(&self, managed:&Map<String>) -> Result<Snapshot> {
                match self { $(Self::$ty(p) => p.discover(managed).await),+ }
            }
        }
        impl Writer for Backend {
            async fn preflight(&self, a:&Action) -> Result<()> {
                match self { $(Self::$ty(p) => p.preflight(a).await),+ }
            }
            async fn execute(&self,a:&Action,s:&Snapshot) -> Result<Option<String>> {
                match self { $(Self::$ty(p) => p.execute(a,s).await),+ }
            }
        }
    }
}
backends! {
    addyio => Addy, "ADDYIO_API_KEY", "Inherited routes are skipped. Domain settings are read-only. Only explicit recipient attachments are tracked.";
    simplelogin => SimpleLogin, "SIMPLELOGIN_API_KEY", "";
    cloudflare => Cloudflare, "CLOUDFLARE_API_TOKEN", "Read-only zone inventory. Only literal single-destination forwards are supported. Catch-all represents forwarding. Review priorities, routing status and DNS separately.";
    stalwart => Stalwart, "STALWART_API_TOKEN", "Read-only JMAP inventory of user accounts and explicit aliases. Groups, lists, domain synonyms, delivery status and non-user catch-all destinations are outside this model.";
}
