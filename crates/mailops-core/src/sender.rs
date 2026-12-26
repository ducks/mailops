//! Outbound identities are assertions only. They have no ownership or action type.
use crate::{domain, email, provider::Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize)]
pub struct SenderCapabilities {
    pub name: &'static str,
    pub authentication: &'static str,
    pub region_required: bool,
    pub domain_verification: bool,
    pub signing_enabled: bool,
    pub historical_dkim: bool,
    pub mx_failure: bool,
    pub email_return_path: bool,
    pub sending_state: bool,
    pub domain_inventory: crate::provider::Support,
    pub email_inventory: crate::provider::Support,
    pub dkim: crate::provider::Support,
    pub return_path: crate::provider::Support,
    pub email_verification: crate::provider::Support,
}

pub fn normalize(value: &str) -> Result<String> {
    let value = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if !domain(&value) || value.parse::<std::net::IpAddr>().is_ok() {
        return Err("invalid sender domain".into());
    }
    Ok(value)
}
pub fn address(value: &str) -> Result<String> {
    let (local, d) = value.split_once('@').ok_or("invalid sender address")?;
    let value = format!("{local}@{}", normalize(d)?);
    if !email(&value) {
        return Err("invalid sender address".into());
    }
    Ok(value)
}
fn parse_domain<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    normalize(&String::deserialize(d)?).map_err(serde::de::Error::custom)
}
fn parse_email<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    address(&String::deserialize(d)?).map_err(serde::de::Error::custom)
}
fn parse_path<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)?
        .as_deref()
        .map(normalize)
        .transpose()
        .map_err(serde::de::Error::custom)
}
fn parse_selectors<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    let mut selectors = Option::<Vec<String>>::deserialize(d)?;
    if let Some(v) = &mut selectors {
        for selector in &mut *v {
            selector.make_ascii_lowercase()
        }
        v.sort();
    }
    Ok(selectors)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Subject {
    Domain {
        #[serde(deserialize_with = "parse_domain")]
        domain: String,
    },
    Email {
        #[serde(deserialize_with = "parse_email")]
        address: String,
    },
}
impl Subject {
    pub fn name(&self) -> &str {
        match self {
            Self::Domain { domain } => domain,
            Self::Email { address } => address,
        }
    }
    pub fn domain(&self) -> &str {
        self.name().split_once('@').map_or(self.name(), |(_, d)| d)
    }
    pub fn is_domain(&self) -> bool {
        matches!(self, Self::Domain { .. })
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    Verified,
    PreviouslyVerified,
    Unverified,
    Pending,
    Failed,
    TemporaryFailure,
    NotStarted,
    Unknown,
    Unsupported,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MxFailure {
    UseDefault,
    Reject,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SigningOrigin {
    Managed,
    External,
    Replica,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Dkim {
    pub signing_enabled: Option<bool>,
    pub status: Verification,
    pub selectors: Vec<String>,
    pub origin: Option<SigningOrigin>,
    pub parent_region: Option<String>,
    pub key_bits: Option<u16>,
    pub weak: Option<bool>,
    pub pending_selector: Option<String>,
    pub rotation_pending: Option<bool>,
    pub signing_zone: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ReturnPath {
    Default,
    Unknown,
    NotApplicable,
    Custom {
        domain: String,
        status: Verification,
        mx_failure: Option<MxFailure>,
        expected_cname: Option<String>,
        expected_mx: Option<String>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sender {
    pub id: String,
    #[serde(flatten)]
    pub subject: Subject,
    pub verification: Verification,
    pub verified_for_sending: Option<bool>,
    pub sending_enabled: Option<bool>,
    pub dkim: Option<Dkim>,
    pub return_path: ReturnPath,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Assertion {
    #[serde(flatten)]
    pub subject: Subject,
    pub verification: Option<Verification>,
    pub verified_for_sending: Option<bool>,
    pub sending_enabled: Option<bool>,
    pub dkim_signing: Option<bool>,
    pub dkim_status: Option<Verification>,
    pub dkim_weak: Option<bool>,
    pub dkim_origin: Option<SigningOrigin>,
    pub dkim_key_bits: Option<u16>,
    #[serde(default, deserialize_with = "parse_selectors")]
    pub dkim_selectors: Option<Vec<String>>,
    pub custom_return_path: Option<bool>,
    #[serde(default, deserialize_with = "parse_path")]
    pub return_path: Option<String>,
    pub return_path_status: Option<Verification>,
    pub mx_failure: Option<MxFailure>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aspect {
    Verification,
    Dkim,
    ReturnPath,
}
pub struct Difference {
    pub aspect: Aspect,
    pub message: String,
    pub unknown: bool,
}
impl Assertion {
    pub fn validate(&self, c: SenderCapabilities) -> Result<()> {
        use Verification::*;
        let domain = self.subject.is_domain();
        let valid = |v| {
            matches!(
                v,
                Verified | Pending | Failed | NotStarted | TemporaryFailure
            )
        };
        if self.verification.is_some_and(|v| {
            if domain || c.domain_verification {
                !valid(v) || !c.domain_verification
            } else {
                !matches!(v, Verified | Unverified)
            }
        }) || (!c.sending_state
            && (self.verified_for_sending.is_some() || self.sending_enabled.is_some()))
            || (!domain
                && (self.dkim_signing.is_some()
                    || self.dkim_status.is_some()
                    || self.dkim_weak.is_some()
                    || self.dkim_selectors.is_some()
                    || self.dkim_key_bits.is_some()
                    || self.dkim_origin.is_some()))
            || (!domain
                && !c.email_return_path
                && (self.custom_return_path.is_some()
                    || self.return_path.is_some()
                    || self.return_path_status.is_some()
                    || self.mx_failure.is_some()))
            || (self.dkim_signing.is_some()
                || self.dkim_origin.is_some()
                || self.dkim_key_bits.is_some())
                && !c.signing_enabled
            || self.dkim_key_bits.is_some_and(|bits| {
                !matches!(bits, 1024 | 2048) || self.dkim_origin == Some(SigningOrigin::External)
            })
            || self.dkim_selectors.as_ref().is_some_and(|v| {
                v.is_empty()
                    || v.len() > 32
                    || v.windows(2).any(|p| p[0] == p[1])
                    || v.iter().any(|s| {
                        !crate::domain(&format!("{s}.x"))
                            || s.len() + self.subject.domain().len() + 12 > 253
                    })
            })
            || self.dkim_weak.is_some() && !c.historical_dkim
            || self.dkim_status.is_some_and(|v| {
                if c.historical_dkim {
                    !matches!(v, PreviouslyVerified | Unverified)
                } else {
                    !valid(v)
                }
            })
            || self.mx_failure.is_some() && !c.mx_failure
            || self.custom_return_path == Some(false)
                && (self.return_path.is_some()
                    || self.return_path_status.is_some()
                    || self.mx_failure.is_some())
            || self.return_path_status.is_some_and(|v| {
                if c.mx_failure {
                    !valid(v) || v == NotStarted
                } else {
                    !matches!(v, Verified | Unverified)
                }
            })
            || self.return_path.as_ref().is_some_and(|p| {
                c.mx_failure && !p.ends_with(&format!(".{}", self.subject.domain()))
            })
        {
            return Err(format!(
                "unsupported or contradictory sender assertion for {}",
                self.subject.name()
            ));
        }
        Ok(())
    }
    pub fn differences(&self, actual: &Sender) -> Vec<Difference> {
        let got = actual.assertion();
        let mut result = vec![];
        macro_rules! compare {
            ($aspect:ident,$($field:ident),*) => {$(
                if let Some(expected)=&self.$field && Some(expected)!=got.$field.as_ref(){
                    let absent=matches!(actual.return_path,ReturnPath::Default)&&Aspect::$aspect==Aspect::ReturnPath;
                    let observed=got.$field.as_ref().map_or_else(||if absent{"not configured".into()}else{"unknown".into()},|v|format!("{v:?}"));
                    result.push(Difference{aspect:Aspect::$aspect,unknown:got.$field.is_none()&&!absent,
                        message:format!("{} expected {expected:?}, observed {observed}",stringify!($field))});
                }
            )*}
        }
        compare!(
            Verification,
            verification,
            verified_for_sending,
            sending_enabled
        );
        compare!(
            Dkim,
            dkim_signing,
            dkim_status,
            dkim_weak,
            dkim_selectors,
            dkim_origin,
            dkim_key_bits
        );
        compare!(
            ReturnPath,
            custom_return_path,
            return_path,
            return_path_status,
            mx_failure
        );
        result
    }
}
impl Sender {
    pub fn imported(&self) -> Assertion {
        let mut a = self.assertion();
        // Rotation is monitored through health history. Only pin selectors by hand.
        a.dkim_selectors = None;
        if a.return_path.is_some() {
            a.custom_return_path = None
        }
        if a.dkim_origin == Some(SigningOrigin::External) {
            a.dkim_key_bits = None
        }
        a
    }
    fn assertion(&self) -> Assertion {
        use Verification::*;
        let known = |v| (!matches!(v, Unknown | Unsupported)).then_some(v);
        let (custom_return_path, return_path, return_path_status, mx_failure) =
            match &self.return_path {
                ReturnPath::Default => (Some(false), None, None, None),
                ReturnPath::Custom {
                    domain,
                    status,
                    mx_failure,
                    ..
                } => (
                    Some(true),
                    Some(domain.clone()),
                    known(*status),
                    *mx_failure,
                ),
                _ => (None, None, None, None),
            };
        let d = self.dkim.as_ref();
        Assertion {
            subject: self.subject.clone(),
            verification: known(self.verification),
            verified_for_sending: self.verified_for_sending,
            sending_enabled: self.sending_enabled,
            dkim_signing: d.and_then(|d| d.signing_enabled),
            dkim_status: d.and_then(|d| known(d.status)),
            dkim_origin: d.and_then(|d| d.origin.clone()),
            dkim_selectors: d
                .filter(|d| !d.selectors.is_empty())
                .map(|d| d.selectors.clone()),
            dkim_key_bits: d.and_then(|d| d.key_bits),
            dkim_weak: d.and_then(|d| d.weak),
            custom_return_path,
            return_path,
            return_path_status,
            mx_failure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    #[test]
    fn stable_case_normalization_and_strict_subjects() {
        let c = Config::parse(
            r#"version=1
[providers.tx]
type="ses"
region="us-west-2"
[[senders.tx]]
kind="domain"
domain="EXAMPLE.ORG."
dkim_selectors=["Z","a"]
[[senders.tx]]
kind="email"
address="User+Ops@EXAMPLE.ORG."
"#,
        )
        .unwrap();
        let items = &c.senders["tx"];
        assert_eq!(items[0].subject.name(), "example.org");
        assert_eq!(items[0].dkim_selectors.as_ref().unwrap(), &["a", "z"]);
        assert_eq!(items[1].subject.name(), "User+Ops@example.org");
        assert_eq!(Config::parse(&c.render().unwrap()).unwrap(), c);
        for invalid in [
            "",
            "@example.org",
            "x@x",
            "a@a..org",
            "a@example.org..",
            "a@127.0.0.1",
            "x@é.org",
        ] {
            assert!(address(invalid).is_err());
        }
    }
    #[test]
    fn observation_ids_and_optional_expectations() {
        let mut observed = Sender {
            id: "opaque".into(),
            subject: Subject::Domain {
                domain: "example.org".into(),
            },
            verification: Verification::Verified,
            verified_for_sending: None,
            sending_enabled: None,
            dkim: None,
            return_path: ReturnPath::Default,
        };
        let mut expected = observed.imported();
        observed.id = "replacement".into();
        assert!(expected.differences(&observed).is_empty());
        observed.return_path = ReturnPath::Custom {
            domain: "bounce.example.org".into(),
            status: Verification::Verified,
            mx_failure: None,
            expected_cname: None,
            expected_mx: None,
        };
        assert_eq!(expected.differences(&observed).len(), 1);
        expected.custom_return_path = Some(true);
        assert!(expected.differences(&observed).is_empty());
        expected.custom_return_path = None;
        observed.return_path = ReturnPath::Unknown;
        assert!(expected.differences(&observed).is_empty());
        expected.custom_return_path = Some(false);
        assert!(expected.differences(&observed)[0].unknown);
    }
}
