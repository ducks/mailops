use super::*;
use crate::provider::*;
use std::cell::RefCell;

const DOMAIN: &str = "mail.example.org";
const KEY: &str = "hello@mail.example.org";
const ACCOUNT: &str = "simplelogin";
const BOX: &str = "personal@example.com";
struct Fake(RefCell<Snapshot>);
fn caps(_: &Account) -> Result<Capabilities> {
    use Support::*;
    Ok(Capabilities {
        verification: ReadOnly,
        read_only_identities: None,
        senders: None,
        alias_activity: Support::Unsupported,
        alias_create: Native,
        disabled_create: Unsupported,
        routing: Native,
        combined_alias_update: true,
        description: Native,
        enabled: Native,
        domains: ExternalVerification,
        mailboxes: ReadOnly,
        catch_all: Native,
        domain_routing: Native,
        deletion: Unsupported,
    })
}
impl Provider for Fake {
    fn capabilities(&self) -> Capabilities {
        caps(&config().providers[ACCOUNT]).unwrap()
    }
    async fn observe(&self) -> Result<Snapshot> {
        Ok(self.0.borrow().clone())
    }
}
impl Writer for Fake {
    async fn preflight(&self, _: &Action) -> Result<()> {
        Ok(())
    }
    async fn execute(&self, a: &Action, _: &Snapshot) -> Result<Option<String>> {
        let Change::Create { after } = &a.change else {
            panic!("unexpected mutation")
        };
        let mut created = after.clone();
        created.id = "new".into();
        self.0
            .borrow_mut()
            .aliases
            .insert(a.resource.clone(), created);
        Ok(Some("new".into()))
    }
}
fn config() -> Config {
    Config::parse(include_str!("../fixtures/inspect.toml")).unwrap()
}
fn fixture() -> Map<Snapshot> {
    let mut s = Snapshot::default();
    s.domains.insert(
        DOMAIN.into(),
        Domain {
            verified: true,
            id: "d".into(),
            catch_all: false,
            mailboxes: vec![BOX.into()],
        },
    );
    s.mailboxes.insert(
        BOX.into(),
        Mailbox {
            id: "1".into(),
            verified: true,
        },
    );
    s.aliases.insert(
        "dynamic@mail.example.org".into(),
        Alias {
            id: "a".into(),
            enabled: true,
            description: String::new(),
            mailboxes: vec![BOX.into()],
        },
    );
    Map::from([(ACCOUNT.into(), s)])
}
#[tokio::test]
async fn deterministic_create_converges_without_touching_dynamic_aliases() {
    let mut c = config();
    c.domains
        .get_mut(DOMAIN)
        .unwrap()
        .aliases
        .get_mut("hello")
        .unwrap()
        .create_if_missing = true;
    let mut s = fixture();
    let p = plan(&c, &s, &Managed::new(), caps).unwrap();
    assert_eq!(p, plan(&c, &s, &Managed::new(), caps).unwrap());
    assert_eq!(p.actions.len(), 1);
    let fake = Fake(RefCell::new(s[ACCOUNT].clone()));
    reconcile::step(&fake, &p.actions[0], s.get_mut(ACCOUNT).unwrap())
        .await
        .unwrap();
    let managed = Managed::from([(KEY.into(), observed_owner(&c, &s, KEY).unwrap())]);
    assert!(!plan(&c, &s, &managed, caps).unwrap().drift());
    assert_eq!(s[ACCOUNT].aliases.len(), 2);
    let missing = plan(&c, &fixture(), &managed, caps).unwrap();
    assert!(missing.actions.is_empty() && missing.conflicts[0].contains("missing"));
    let mut removed = c.clone();
    removed.domains.get_mut(DOMAIN).unwrap().aliases.clear();
    let p = plan(&removed, &s, &managed, caps).unwrap();
    assert!(p.actions.is_empty() && p.drift());
}
#[test]
fn rejects_unsupported_settings_and_unsafe_initial_status() {
    let mut c = config();
    assert!(
        c.validate(|a| Ok(Capabilities {
            catch_all: Support::Unsupported,
            ..caps(a)?
        }))
        .is_err()
    );
    c.domains
        .get_mut(DOMAIN)
        .unwrap()
        .aliases
        .get_mut("hello")
        .unwrap()
        .enabled = false;
    let p = plan(&c, &fixture(), &Managed::new(), caps).unwrap();
    assert!(p.actions.is_empty() && p.drift())
}
#[test]
fn catch_all_needs_domain_ownership_and_explicit_destination() {
    let mut c = config();
    let s = fixture();
    let z = c.domains.get_mut(DOMAIN).unwrap();
    z.aliases.clear();
    z.catch_all = Some(true);
    let managed = Managed::from([(DOMAIN.into(), observed_owner(&c, &s, DOMAIN).unwrap())]);
    assert!(plan(&c, &s, &managed, caps).unwrap().actions.is_empty());
    c.domains.get_mut(DOMAIN).unwrap().default_mailbox = Some("personal".into());
    assert!(
        plan(&c, &s, &Managed::new(), caps)
            .unwrap()
            .actions
            .is_empty()
    );
    assert!(matches!(
        plan(&c, &s, &managed, caps).unwrap().actions[0].change,
        Change::ConfigureDomain { .. }
    ));
}
#[test]
fn cross_account_references_are_invalid() {
    let mut c = config();
    c.providers
        .insert("other".into(), c.providers[ACCOUNT].clone());
    c.mailboxes.get_mut("personal").unwrap().provider = "other".into();
    assert!(c.validate(caps).is_err())
}

#[test]
fn read_only_drift_never_generates_writes_even_when_managed() {
    let c = config();
    let mut s = fixture();
    let remote = s.get_mut(ACCOUNT).unwrap();
    remote.domains.get_mut(DOMAIN).unwrap().catch_all = true;
    remote.aliases.insert(
        KEY.into(),
        Alias {
            id: "existing".into(),
            description: String::new(),
            enabled: true,
            mailboxes: vec![BOX.into()],
        },
    );
    let managed = [DOMAIN, KEY]
        .map(|key| (key.into(), observed_owner(&c, &s, key).unwrap()))
        .into();
    let p = plan(&c, &s, &managed, |a| {
        Ok(Capabilities {
            description: Support::ReadOnly,
            catch_all: Support::ReadOnly,
            ..caps(a)?
        })
    })
    .unwrap();
    assert!(p.actions.is_empty());
    assert_eq!(p.conflicts.len(), 2);
    assert!(p.conflicts.iter().all(|c| c.contains("read-only")));
}
