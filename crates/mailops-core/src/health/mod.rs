//! Diagnostic inputs and results are deliberately absent from plans and managed state.
use super::*;
use std::time::Instant;

pub mod routing;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Health {
    pub timeout_seconds: Option<u64>,
    pub defaults: Policy,
    pub api_expires_at: Map<u64>,
    pub domains: Map<DomainHealth>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub isolate: Option<bool>,
    pub allow_to: Option<Vec<String>>,
    pub allow_catch_all: Option<bool>,
    pub dns: Option<bool>,
    pub require_spf: Option<bool>,
    pub require_dmarc: Option<bool>,
    pub require_dkim: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DomainHealth {
    pub account: Option<String>,
    pub policy: Policy,
    pub selectors: Vec<String>,
    pub expected_mx: Vec<String>,
    pub imap: Option<Service>,
    pub smtp: Option<Service>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub host: String,
    pub port: Option<u16>,
    #[serde(default)]
    pub authenticate: bool,
    pub username_env: Option<String>,
    pub password_env: Option<String>,
}

impl Health {
    pub fn settings(&self, domain: &str) -> DomainHealth {
        let mut settings = self.domains.get(domain).cloned().unwrap_or_default();
        let p = &mut settings.policy;
        let d = &self.defaults;
        p.isolate = p.isolate.or(d.isolate);
        p.allow_to = p.allow_to.take().or_else(|| d.allow_to.clone());
        p.allow_catch_all = p.allow_catch_all.or(d.allow_catch_all);
        p.dns = p.dns.or(d.dns);
        p.require_spf = p.require_spf.or(d.require_spf);
        p.require_dmarc = p.require_dmarc.or(d.require_dmarc);
        p.require_dkim = p.require_dkim.or(d.require_dkim);
        settings
    }
    pub fn validate(&self, config: &Config) -> Result<()> {
        if self
            .timeout_seconds
            .is_some_and(|n| !(1..=300).contains(&n))
        {
            return Err("health timeout must be 1 through 300 seconds".into());
        }
        for p in std::iter::once(&self.defaults).chain(self.domains.values().map(|v| &v.policy)) {
            if p.allow_to.iter().flatten().any(|v| !domain(v)) {
                return Err("invalid health domain exception".into());
            }
        }
        if self
            .api_expires_at
            .keys()
            .any(|a| !config.providers.contains_key(a))
        {
            return Err("unknown health API account".into());
        }
        let mut logins = BTreeSet::new();
        for (name, s) in &self.domains {
            if !domain(name)
                || match (config.domains.get(name), s.account.as_ref()) {
                    (Some(z), Some(a)) => z.provider != *a,
                    (None, Some(a)) => !config.providers.contains_key(a),
                    (None, None) => {
                        !config
                            .senders
                            .values()
                            .flatten()
                            .any(|s| s.subject.domain() == name)
                            || s.imap.is_some()
                            || s.smtp.is_some()
                    }
                    _ => false,
                }
            {
                return Err("health policy refers to an undeclared domain".into());
            }
            if s.selectors.len() > 32
                || s.selectors
                    .iter()
                    .any(|sel| !domain(&format!("{sel}.x")) || sel.len() + name.len() + 12 > 253)
                || s.expected_mx.iter().any(|v| mx(v).is_none())
            {
                return Err("invalid health DKIM selector or MX preference and host".into());
            }
            for (service, port) in [(&s.imap, 993), (&s.smtp, 465)] {
                let Some(s) = service else { continue };
                let env = |key: &String| {
                    label(key) && !key.contains('-') && !key.as_bytes()[0].is_ascii_digit()
                };
                if !domain(&s.host)
                    || s.port == Some(0)
                    || match (&s.username_env, &s.password_env) {
                        (Some(u), Some(p)) => {
                            !s.authenticate
                                || !env(u)
                                || !env(p)
                                || u == p
                                || !logins.insert((&s.host, s.port.unwrap_or(port), u))
                        }
                        (None, None) => s.authenticate,
                        _ => true,
                    }
                {
                    return Err("invalid or duplicate health service login, host or port".into());
                }
            }
        }
        Ok(())
    }
}

pub fn mx(record: &str) -> Option<(u16, String)> {
    let mut cols = record.split_ascii_whitespace();
    let priority = cols.next()?.parse().ok()?;
    let host = cols.next()?.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    (cols.next().is_none() && domain(host) && host.parse::<std::net::IpAddr>().is_err())
        .then(|| (priority, host.to_owned()))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Skip,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub category: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
}
macro_rules! catalog {
    ($($key:ident,$id:literal,$category:literal,$name:literal,$desc:literal,$fix:literal;)+)=>{
        $(pub const $key:Check=Check{id:$id,category:$category,name:$name,description:$desc,remediation:$fix};)+
        pub const CHECKS:&[Check]=&[$($key),+];
    }
}
catalog! {
    SENDER_VERIFY,"sender.verification","sender","Sender verification","Inspect explicit domain and sender verification","Review the sender identity and sending authorization at the provider.";
    SENDER_DKIM,"sender.dkim","sender","Sender DKIM","Inspect provider signing and key evidence","Review the active signing configuration and check DNS separately.";
    SENDER_PATH,"sender.return_path","sender","Return path","Inspect provider bounce domain and verification","Review custom return path and fallback settings at the provider.";
    PATH_DNS,"sender.return_path_dns","sender","Return path DNS","Compare expected return path MX or CNAME","Check the custom bounce domain record at the DNS host.";
    EXPIRY,"auth.expiry","auth","Credential expiry","Check known API token expiry metadata","Rotate the provider credential and refresh expiry metadata.";
    API,"auth.api","auth","Provider API","Read inventory once per account","Check the endpoint, credentials and read permissions.";
    VERIFIED,"routing.verified","routing","Domain verification","Provider verification status","Check domain verification in the dashboard.";
    ALIASES,"routing.aliases","routing","Alias destinations","Inspect missing targets, chains and loops","Trace active destinations and verify terminal mailboxes.";
    BOUNDARY,"routing.isolation","routing","Forwarding boundaries","Check cross-domain paths against the isolation policy","Review allowed destinations and verify SRS, DKIM preservation and alignment with message headers.";
    CATCH,"routing.catch_all","routing","Catch-all","Check activation, isolation and default destinations","Review wildcard routing and bounce handling in the dashboard.";
    MX,"dns.mx","dns","MX","Check exchanges and their addresses","Verify intended receiving hosts and priorities before changing MX.";
    SPF,"dns.spf","dns","SPF","Inspect SPF policy and reachable DNS mechanisms","Review SPF syntax, includes, redirect and lookup budget.";
    DKIM,"dns.dkim","dns","DKIM","Inspect declared selector public keys","Confirm active selectors and publish valid provider keys.";
    DMARC,"dns.dmarc","dns","DMARC","Inspect policy, inheritance, alignment and reporting","Review policy and reporting before tightening enforcement.";
    IMAP_TLS,"tls.imap","tls","IMAP TLS","Connect with implicit TLS and inspect certificate lifetime","Check IMAP host, port, certificate chain and expiry.";
    SMTP_TLS,"tls.smtp","tls","SMTP TLS","Connect with implicit TLS and inspect certificate lifetime","Check SMTP submission host, port, certificate chain and expiry.";
    IMAP_AUTH,"auth.imap","auth","IMAP authentication","Attempt one configured login over verified TLS","Check the app password and supported authentication methods.";
    SMTP_AUTH,"auth.smtp","auth","SMTP authentication","Attempt one configured login over verified TLS","Check the submission credentials and supported authentication methods.";
}

#[derive(Debug, Serialize)]
pub struct Finding {
    #[serde(flatten)]
    pub check: Check,
    pub account: String,
    pub domain: Option<String>,
    pub status: Status,
    pub evidence: String,
    pub duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip)]
    pub fingerprint: Option<String>,
    #[serde(skip)]
    pub inventory_unavailable: bool,
}

impl Check {
    pub fn finding(
        self,
        account: &str,
        domain: Option<&str>,
        start: Instant,
        status: Status,
        evidence: impl Into<String>,
    ) -> Finding {
        Finding {
            check: self,
            account: account.into(),
            domain: domain.map(str::to_owned),
            status,
            evidence: evidence.into(),
            subject_id: None,
            provider: None,
            region: None,
            fingerprint: None,
            inventory_unavailable: false,
            duration_ms: start.elapsed().as_millis(),
        }
    }
}
