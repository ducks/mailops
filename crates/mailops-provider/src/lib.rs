//! Register each backend once. Forward optimized inventory methods as well as writes.
use mailops_core::Account;
use mailops_core::provider::*;

mod addyio;
mod auth;
pub use auth::credential;
mod cloudflare;
mod directory;
mod fastmail;
mod gmail;
pub mod http;
mod microsoft365;
mod postmark;
mod proton;
mod ses;
mod simplelogin;
mod stalwart;
mod transactional;
mod workspace;

// Only token providers resolve a secret during construction. AWS credentials
// are resolved by the regional session when observation actually starts.
macro_rules! validate_account {
    (ses, $a:expr) => {
        ses::validate($a).map(|_| ())
    };
    ($module:ident, $a:expr) => {{
        if $a.region.is_some() || $a.profile.is_some() {
            return Err("region and profile require SES".into());
        }
        $module::endpoint($a.base_url.as_deref()).map(|_| ())
    }};
}
macro_rules! construct {
    (ses, $ty:ident, $a:expr, $token:expr) => {
        ses::$ty::from_account($a)
    };
    ($module:ident, $ty:ident, $a:expr, $token:expr) => {
        $module::$ty::new($a.base_url.as_deref(), &$token?)
    };
}

fn prepared(a: &Account) -> Result<Account> {
    resolve(a)?;
    let mut settings = a.clone();
    if settings.api_key_env.is_empty() {
        settings.api_key_env = defaults(&a.kind)?.0.into();
    }
    Ok(settings)
}

macro_rules! backends {
    ($($name:literal, $module:ident => $ty:ident, $key:literal, $warning:literal;)+) => {
        pub enum Backend { $($ty($module::$ty)),+ }

        pub fn providers() -> Map<Capabilities> {
            Map::from([$(($name.into(), $module::CAPS)),+])
        }
        pub fn defaults(kind: &str) -> Result<(&'static str,&'static str)> {
            match kind {
                $($name => Ok(($key, $warning)),)+
                _ => Err("unsupported provider type".into()),
            }
        }
        pub fn resolve(a: &Account) -> Result<Capabilities> {
            match a.kind.as_str() {
                $($name => {
                    validate_account!($module, a)?;
                    Ok($module::CAPS)
                },)+
                _ => Err("unsupported provider type".into()),
            }
        }
        pub fn client(a: &Account) -> Result<Backend> {
            let a = &prepared(a)?;
            match a.kind.as_str() {
                $($name => construct!($module, $ty, a, auth::token(a)).map(Backend::$ty),)+
                _ => Err("unsupported provider type".into()),
            }
        }
        pub async fn diagnostic_client(a: &Account) -> Result<Backend> {
            let a = &prepared(a)?;
            match a.kind.as_str() {
                $($name => construct!($module, $ty, a, credential(a).await).map(Backend::$ty),)+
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
    "ses", ses => Ses, "", "Regional sender assertions only. Verification does not establish production access.";
    "postmark", postmark => Postmark, "POSTMARK_ACCOUNT_TOKEN", "Account-level inspection only. DKIM verification is historical and does not prove current DNS.";
    "proton", proton => Proton, "PROTON_SCIM_TOKEN", "Organization SCIM users only. Active means provisioned. No native mailbox, personal address or forwarding inventory. Use SimpleLogin for linked hide-my-email aliases.";
    "microsoft365", microsoft365 => Microsoft365, "MICROSOFT365_ACCESS_TOKEN", "Read-only Microsoft Graph SMTP assignments. Excludes users without SMTP addresses, groups, forwarding rules and non-SMTP proxies. Assigned addresses do not prove delivery.";
    "gmail", gmail => Gmail, "GMAIL_ACCESS_TOKEN", "Read-only sending identities, forwarding destinations, automatic forwarding and filter targets. Filter conditions and incoming aliases are excluded.";
    "google-workspace", workspace => Workspace, "GOOGLE_WORKSPACE_ACCESS_TOKEN", "Read-only user aliases and directory status. Enabled means assigned. Group aliases and actual delivery are outside this inventory.";
    "fastmail", fastmail => Fastmail, "FASTMAIL_API_TOKEN", "Read-only Masked Email identities. Disabled addresses deliver to trash. Pending addresses can expire.";
    "addyio", addyio => Addy, "ADDYIO_API_KEY", "Inherited routes are skipped. Domain settings are read-only. Only explicit recipient attachments are tracked.";
    "simplelogin", simplelogin => SimpleLogin, "SIMPLELOGIN_API_KEY", "";
    "cloudflare", cloudflare => Cloudflare, "CLOUDFLARE_API_TOKEN", "Read-only zone inventory. Only literal single-destination forwards are supported. Catch-all represents forwarding. Review priorities, routing status and DNS separately.";
    "stalwart", stalwart => Stalwart, "STALWART_API_TOKEN", "Read-only JMAP inventory of user accounts and explicit aliases. Groups, lists, domain synonyms, delivery status and non-user catch-all destinations are outside this model.";
}

const INSPECTION: Capabilities = Capabilities {
    verification: Support::Unsupported,
    read_only_identities: None,
    senders: None,
    alias_activity: Support::Unsupported,
    alias_create: Support::Unsupported,
    disabled_create: Support::Unsupported,
    routing: Support::Unsupported,
    combined_alias_update: false,
    description: Support::Unsupported,
    enabled: Support::Unsupported,
    domains: Support::Unsupported,
    mailboxes: Support::Unsupported,
    catch_all: Support::Unsupported,
    domain_routing: Support::Unsupported,
    deletion: Support::Unsupported,
};

fn checked(mut s: Snapshot) -> Result<Snapshot> {
    s.identities.sort_by(|a, b| a.key().cmp(&b.key()));
    if s.identities.iter().any(|i| !mailops_core::email(i.key().1))
        || s.identities.windows(2).any(|a| a[0].key() == a[1].key())
    {
        return Err("invalid or duplicate provider identity".into());
    }
    Ok(s)
}
