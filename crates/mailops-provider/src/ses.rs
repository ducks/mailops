//! SES v2. The only requests are ListEmailIdentities and GetEmailIdentity.
use super::*;
use crate::transactional::{client, read, selector};
use aws_credential_types::Credentials;
use aws_runtime::env_config::{file::EnvConfigFiles, section::EnvConfigSections, source};
use aws_sigv4::{
    http_request::{SignableBody, SignableRequest, SigningSettings, sign},
    sign::v4,
};
use aws_types::os_shim_internal::{Env, Fs};
use mailops_core::sender::{Verification, *};
use reqwest::{Client, header::HeaderValue};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime},
};
use tokio::time::Instant;

pub const CAPS: Capabilities = Capabilities {
    senders: Some(SenderCapabilities {
        name: "Amazon SES",
        authentication: "aws_sigv4",
        region_required: true,
        domain_verification: true,
        signing_enabled: true,
        historical_dkim: false,
        mx_failure: true,
        email_return_path: true,
        sending_state: true,
        domain_inventory: Support::ReadOnly,
        email_inventory: Support::ReadOnly,
        dkim: Support::ReadOnly,
        return_path: Support::ReadOnly,
        email_verification: Support::ReadOnly,
    }),
    ..INSPECTION
};
// SES HTTPS API endpoints, not SMTP endpoints (AWS General Reference).
const REGIONS: &[&str] = &[
    "af-south-1",
    "ap-east-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-south-1",
    "ap-south-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-southeast-3",
    "ap-southeast-4",
    "ap-southeast-5",
    "ap-southeast-6",
    "ap-southeast-7",
    "ca-central-1",
    "ca-west-1",
    "eu-central-1",
    "eu-central-2",
    "eu-north-1",
    "eu-south-1",
    "eu-south-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "il-central-1",
    "me-south-1",
    "mx-central-1",
    "sa-east-1",
    "us-east-1",
    "us-east-2",
    "us-gov-east-1",
    "us-gov-west-1",
    "us-west-1",
    "us-west-2",
];
pub fn validate(a: &Account) -> Result<&str> {
    let region = a
        .region
        .as_deref()
        .filter(|r| REGIONS.contains(r))
        .ok_or("SES requires an explicit supported region")?;
    if a.base_url.is_some()
        || !a.api_key_env.is_empty()
        || a.profile
            .as_ref()
            .is_some_and(|p| p.trim().is_empty() || p.chars().any(char::is_control))
    {
        return Err("SES accepts only region and an optional AWS profile".into());
    }
    Ok(region)
}
const AUTH: &str =
    "AWS credentials unavailable; check the selected static profile or AWS environment";
async fn credentials(profile: Option<&str>, env: Env, fs: Fs) -> Result<Credentials> {
    let key = env.get("AWS_ACCESS_KEY_ID").ok();
    let secret = env.get("AWS_SECRET_ACCESS_KEY").ok();
    let session = env.get("AWS_SESSION_TOKEN").ok();
    let (id, secret, session) =
        if profile.is_none() && (key.is_some() || secret.is_some() || session.is_some()) {
            (key, secret, session)
        } else {
            let files = source::load(&env, &fs, &EnvConfigFiles::default())
                .await
                .map_err(|_| AUTH)?;
            let profiles = EnvConfigSections::parse(files).map_err(|_| AUTH)?;
            let p = profiles
                .get_profile(profile.unwrap_or(profiles.selected_profile()))
                .ok_or(AUTH)?;
            if [
                "role_arn",
                "credential_process",
                "sso_session",
                "sso_start_url",
                "web_identity_token_file",
                "source_profile",
                "credential_source",
                "login_session",
            ]
            .iter()
            .any(|k| p.get(k).is_some())
            {
                return Err(
                    "unsupported AWS profile mechanism; export temporary AWS credentials".into(),
                );
            }
            (
                p.get("aws_access_key_id").map(str::to_owned),
                p.get("aws_secret_access_key").map(str::to_owned),
                p.get("aws_session_token").map(str::to_owned),
            )
        };
    let valid = |v: &String| !v.is_empty() && v.bytes().all(|c| c.is_ascii_graphic());
    if session.as_ref().is_some_and(|s| !valid(s)) {
        return Err(AUTH.into());
    }
    Ok(Credentials::new(
        id.filter(valid).ok_or(AUTH)?,
        secret.filter(valid).ok_or(AUTH)?,
        session,
        None,
        "MailOps",
    ))
}
pub struct Ses {
    region: String,
    profile: Option<String>,
    client: Client,
}
impl Ses {
    pub fn from_account(a: &Account) -> Result<Self> {
        Ok(Self {
            region: validate(a)?.into(),
            profile: a.profile.clone(),
            client: client()?,
        })
    }
}
enum Operation<'a> {
    List(Option<&'a str>),
    Get(&'a str),
}
struct Session<'a> {
    ses: &'a Ses,
    base: String,
    credentials: Credentials,
    next: Instant,
    pace: Duration,
}
impl Session<'_> {
    async fn request<T: serde::de::DeserializeOwned>(&mut self, op: Operation<'_>) -> Result<T> {
        let (name, method, path, body) = match op {
            Operation::List(token) => {
                let mut body = serde_json::json!({"PageSize":1000});
                if let Some(token) = token {
                    body["NextToken"] = token.into()
                }
                (
                    "ListEmailIdentities",
                    "POST",
                    "/v2/email/list-identities".into(),
                    body.to_string(),
                )
            }
            Operation::Get(value) => {
                use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
                let encoded = utf8_percent_encode(
                    value,
                    const {
                        &NON_ALPHANUMERIC
                            .remove(b'-')
                            .remove(b'.')
                            .remove(b'_')
                            .remove(b'~')
                    },
                )
                .to_string();
                (
                    "GetEmailIdentity",
                    "GET",
                    format!("/v2/email/identities/{encoded}"),
                    String::new(),
                )
            }
        };
        tokio::time::sleep_until(self.next).await;
        let url = format!("{}{path}", self.base);
        let identity = self.credentials.clone().into();
        let result = read(|| {
            self.next = Instant::now() + self.pace;
            let params = v4::SigningParams::builder()
                .identity(&identity)
                .region(&self.ses.region)
                .name("ses")
                .time(SystemTime::now())
                .settings(SigningSettings::default())
                .build()
                .map_err(|_| AUTH)?
                .into();
            let signable = SignableRequest::new(
                method,
                &url,
                std::iter::empty(),
                SignableBody::Bytes(body.as_bytes()),
            )
            .map_err(|_| "invalid SES request")?;
            let (instructions, _) = sign(signable, &params).map_err(|_| AUTH)?.into_parts();
            let mut req = if method == "GET" {
                self.ses.client.get(&url)
            } else {
                self.ses
                    .client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .body(body.clone())
            };
            for (key, value) in instructions.headers() {
                let mut h = HeaderValue::from_str(value).map_err(|_| AUTH)?;
                h.set_sensitive(true);
                req = req.header(key, h)
            }
            Ok(req)
        })
        .await;
        result.map_err(|e| format!("SES {} ses:{name}: {e}", self.ses.region))
    }
    async fn inventory(&mut self) -> Result<Snapshot> {
        let mut subjects = BTreeMap::new();
        let mut tokens = BTreeSet::new();
        let mut next = None;
        loop {
            let page: Page = self.request(Operation::List(next.as_deref())).await?;
            if page.email_identities.len() > 1000
                || page.email_identities.is_empty() && page.next_token.is_some()
            {
                return Err("incomplete SES page".into());
            }
            for row in page.email_identities {
                let subject = match row.identity_type.as_str() {
                    "DOMAIN" => Subject::Domain {
                        domain: normalize(&row.identity_name)?,
                    },
                    "EMAIL_ADDRESS" => Subject::Email {
                        address: address(&row.identity_name)?,
                    },
                    _ => return Err("unsupported SES identity type".into()),
                };
                if subjects.insert(subject, row).is_some() {
                    return Err("duplicate SES sender".into());
                }
            }
            let Some(token) = page.next_token else { break };
            if token.trim().is_empty() || !tokens.insert(token.clone()) || tokens.len() > 10000 {
                return Err("invalid SES continuation".into());
            }
            next = Some(token);
        }
        let mut snapshot = Snapshot::default();
        for (subject, row) in subjects {
            let detail: Detail = self.request(Operation::Get(&row.identity_name)).await?;
            snapshot
                .senders
                .push(detail.normalize(subject, row, &self.ses.region)?);
        }
        Ok(snapshot)
    }
}
impl Provider for Ses {
    fn capabilities(&self) -> Capabilities {
        CAPS
    }
    async fn observe(&self) -> Result<Snapshot> {
        #[cfg(feature = "fixture-transport")]
        if let Some(base) = transactional::fixture("MAILOPS_TEST_SES_PORT")? {
            return Session {
                ses: self,
                base,
                credentials: Credentials::new(
                    "fixture-id",
                    "fixture-key",
                    Some("fixture-session".into()),
                    None,
                    "mock",
                ),
                next: Instant::now(),
                pace: Duration::ZERO,
            }
            .inventory()
            .await;
        }
        let base = format!("https://email.{}.amazonaws.com", self.region);
        let credentials = credentials(self.profile.as_deref(), Env::real(), Fs::real()).await?;
        Session {
            ses: self,
            base,
            credentials,
            next: Instant::now(),
            pace: Duration::from_secs(1),
        }
        .inventory()
        .await
    }
}
impl Writer for Ses {}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Page {
    email_identities: Vec<Row>,
    next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    identity_name: String,
    identity_type: String,
    verification_status: Option<String>,
    sending_enabled: Option<bool>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Detail {
    identity_type: Option<String>,
    verification_status: Option<String>,
    verified_for_sending_status: Option<bool>,
    dkim_attributes: Option<Signing>,
    mail_from_attributes: Option<MailFrom>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Signing {
    signing_enabled: Option<bool>,
    status: Option<String>,
    signing_attributes_origin: Option<String>,
    current_signing_key_length: Option<String>,
    tokens: Option<Vec<String>>,
    signing_hosted_zone: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MailFrom {
    mail_from_domain: String,
    mail_from_domain_status: Option<String>,
    behavior_on_mx_failure: Option<String>,
}
fn status(value: Option<&str>) -> Verification {
    use Verification::*;
    match value {
        Some("SUCCESS") => Verified,
        Some("PENDING") => Pending,
        Some("NOT_STARTED") => NotStarted,
        Some("FAILED") => Failed,
        Some("TEMPORARY_FAILURE") => TemporaryFailure,
        _ => Unknown,
    }
}
impl Signing {
    fn normalize(self, domain: &str) -> Result<Dkim> {
        let selectors = self
            .tokens
            .unwrap_or_default()
            .iter()
            .map(|s| selector(s, domain))
            .collect::<Result<BTreeSet<_>>>()?;
        let parent_region = self
            .signing_attributes_origin
            .as_deref()
            .and_then(|s| s.strip_prefix("AWS_SES_"))
            .map(|s| s.to_ascii_lowercase().replace('_', "-"))
            .filter(|s| REGIONS.contains(&s.as_str()));
        let origin = match self.signing_attributes_origin.as_deref() {
            Some("AWS_SES") => Some(SigningOrigin::Managed),
            Some("EXTERNAL") => Some(SigningOrigin::External),
            _ if parent_region.is_some() => Some(SigningOrigin::Replica),
            _ => None,
        };
        Ok(Dkim {
            signing_enabled: self.signing_enabled,
            status: status(self.status.as_deref()),
            selectors: selectors.into_iter().collect(),
            origin,
            parent_region,
            key_bits: match self.current_signing_key_length.as_deref() {
                Some("RSA_1024_BIT") => Some(1024),
                Some("RSA_2048_BIT") => Some(2048),
                _ => None,
            },
            weak: None,
            pending_selector: None,
            rotation_pending: None,
            signing_zone: self
                .signing_hosted_zone
                .as_deref()
                .map(normalize)
                .transpose()?,
        })
    }
}
impl Detail {
    fn normalize(self, subject: Subject, row: Row, region: &str) -> Result<Sender> {
        if self
            .identity_type
            .as_ref()
            .is_some_and(|t| t != &row.identity_type)
            || self.identity_type.is_none()
                && self.verified_for_sending_status.is_none()
                && self.verification_status.is_none()
                && self.dkim_attributes.is_none()
                && self.mail_from_attributes.is_none()
        {
            return Err("missing or inconsistent SES identity details".into());
        }
        let verification = status(
            self.verification_status
                .or(row.verification_status)
                .as_deref(),
        );
        let return_path = match self.mail_from_attributes {
            None => ReturnPath::Default,
            Some(m) => ReturnPath::Custom {
                domain: normalize(&m.mail_from_domain)?,
                status: status(m.mail_from_domain_status.as_deref()),
                mx_failure: match m.behavior_on_mx_failure.as_deref() {
                    Some("USE_DEFAULT_VALUE") => Some(MxFailure::UseDefault),
                    Some("REJECT_MESSAGE") => Some(MxFailure::Reject),
                    _ => None,
                },
                expected_cname: None,
                expected_mx: Some(format!("10 feedback-smtp.{region}.amazonses.com")),
            },
        };
        let dkim = if subject.is_domain() {
            self.dkim_attributes
                .map(|d| d.normalize(subject.domain()))
                .transpose()?
        } else {
            None
        };
        Ok(Sender {
            id: subject.name().into(),
            subject,
            verification,
            verified_for_sending: self.verified_for_sending_status,
            sending_enabled: row.sending_enabled,
            dkim,
            return_path,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn credentials_are_local_and_explicit_profiles_take_precedence() {
        let env = Env::from_slice(&[
            ("AWS_SHARED_CREDENTIALS_FILE", "/fake/credentials"),
            ("AWS_CONFIG_FILE", "/fake/config"),
            ("AWS_ACCESS_KEY_ID", "environment"),
            ("AWS_SECRET_ACCESS_KEY", "secret-example"),
            ("AWS_SESSION_TOKEN", "session-example"),
        ]);
        let fs = Fs::from_slice(&[
            (
                "/fake/credentials",
                "[test]\naws_access_key_id = account\naws_secret_access_key = secret-profile\naws_session_token = temporary\n",
            ),
            (
                "/fake/config",
                "[profile role]\nrole_arn = arn:example\nsource_profile = test\n",
            ),
        ]);
        let direct = credentials(None, env.clone(), fs.clone()).await.unwrap();
        assert_eq!(direct.access_key_id(), "environment");
        assert_eq!(direct.session_token(), Some("session-example"));
        let named = credentials(Some("test"), env.clone(), fs.clone())
            .await
            .unwrap();
        assert_eq!(named.access_key_id(), "account");
        assert_eq!(named.session_token(), Some("temporary"));
        for profile in ["role", "missing"] {
            assert!(
                credentials(Some(profile), env.clone(), fs.clone())
                    .await
                    .is_err()
            );
        }
        assert!(
            credentials(
                None,
                Env::from_slice(&[("AWS_ACCESS_KEY_ID", "environment")]),
                fs
            )
            .await
            .is_err()
        );
    }
    #[tokio::test]
    async fn writes_fail_before_credentials_or_transport() {
        use mailops_core::provider::{Action, Change, Domain};
        let d = Domain {
            id: "id".into(),
            verified: true,
            catch_all: false,
            mailboxes: vec![],
        };
        let action = Action {
            account: "fixture".into(),
            resource: "example.org".into(),
            change: Change::ConfigureDomain {
                before: d.clone(),
                after: d,
            },
        };
        let ses = Ses {
            region: "us-west-2".into(),
            profile: None,
            client: client().unwrap(),
        };
        let post = postmark::Postmark::new(None, "test-only").unwrap();
        for provider in [Backend::Ses(ses), Backend::Postmark(post)] {
            assert!(provider.preflight(&action).await.is_err());
            assert!(
                provider
                    .execute(&action, &Snapshot::default())
                    .await
                    .is_err()
            );
        }
    }
}
