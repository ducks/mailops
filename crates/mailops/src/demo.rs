//! Deterministic sandbox. No credentials, filesystem, sockets or real provider clients.
use super::*;
use mailops_core::provider::{Action, Alias, Capabilities, Change, Mailbox, Writer};
use std::cell::RefCell;

const ACCOUNT: &str = "demo";
const ADDRESS: &str = "hello@example.org";
struct Memory(RefCell<Snapshot>, Capabilities);
impl Provider for Memory {
    fn capabilities(&self) -> Capabilities {
        self.1
    }
    async fn observe(&self) -> Result<Snapshot> {
        Ok(self.0.borrow().clone())
    }
}
impl Writer for Memory {
    async fn preflight(&self, a: &Action) -> Result<()> {
        if a.resource == ADDRESS
            && a.account == ACCOUNT
            && matches!(a.change, Change::Update { .. })
        {
            Ok(())
        } else {
            Err("unexpected demo action".into())
        }
    }
    async fn execute(&self, a: &Action, _: &Snapshot) -> Result<Option<String>> {
        self.preflight(a).await?;
        if let Change::Update { after, .. } = &a.change {
            self.0
                .borrow_mut()
                .aliases
                .insert(a.resource.clone(), after.clone());
        }
        Ok(None)
    }
}

pub async fn run() -> Result<Value> {
    let account = Account {
        region: None,
        profile: None,
        kind: "simplelogin".into(),
        api_key_env: "DEMO_UNUSED".into(),
        base_url: None,
    };
    let caps = resolve(&account)?;
    let mut s = Snapshot::default();
    for (id, address) in [("1", "inbox@example.com"), ("2", "team@example.com")] {
        s.mailboxes.insert(
            address.into(),
            Mailbox {
                id: id.into(),
                verified: true,
            },
        );
    }
    s.aliases.insert(
        ADDRESS.into(),
        Alias {
            id: "3".into(),
            enabled: true,
            description: "General inquiries".into(),
            mailboxes: vec!["inbox@example.com".into()],
        },
    );
    let memory = Memory(RefCell::new(s), caps);
    let mut snapshots = Map::from([(ACCOUNT.into(), memory.observe().await?)]);
    let (mut config, _) =
        mailops_core::import(ACCOUNT, account, caps, &snapshots[ACCOUNT], &[], &[])?;
    let initial = mailops_core::plan(&config, &snapshots, &Map::new(), resolve)?;
    let managed = Map::from([(
        ADDRESS.into(),
        mailops_core::observed_owner(&config, &snapshots, ADDRESS)?,
    )]);
    config
        .domains
        .get_mut("example.org")
        .unwrap()
        .aliases
        .get_mut("hello")
        .unwrap()
        .mailboxes = vec!["box_2".into()];
    let reviewed = mailops_core::plan(&config, &snapshots, &managed, resolve)?;
    let mut current = Map::from([(ACCOUNT.into(), memory.observe().await?)]);
    mailops_core::plan(&config, &current, &managed, resolve)?.current(&reviewed)?;
    for action in &reviewed.actions {
        memory.preflight(action).await?;
        mailops_core::reconcile::step(&memory, action, snapshots.get_mut(ACCOUNT).unwrap())
            .await
            .map_err(|_| "demo read-back failed")?;
    }
    current.insert(ACCOUNT.into(), memory.observe().await?);
    let after = mailops_core::plan(&config, &current, &managed, resolve)?;
    memory
        .0
        .borrow_mut()
        .aliases
        .get_mut(ADDRESS)
        .unwrap()
        .enabled = false;
    current.insert(ACCOUNT.into(), memory.observe().await?);
    let drift = mailops_core::plan(&config, &current, &managed, resolve)?;
    Ok(
        json!({"offline":true,"imported":initial.unmanaged.len(),"managed":ADDRESS,"actions":reviewed.actions,"completed":reviewed.actions.len(),"converged":!after.drift(),"external_drift":drift.actions}),
    )
}

pub fn print(v: &Value) {
    println!("MailOps demo  /  offline, synthetic account");
    println!(
        "  Import    {} alias, 2 mailboxes, 0 managed",
        v["imported"]
    );
    println!("  Manage    {ADDRESS}");
    let a = &v["actions"][0];
    println!(
        "  Plan      {} -> {}",
        a["before"]["mailboxes"][0].as_str().unwrap(),
        a["after"]["mailboxes"][0].as_str().unwrap()
    );
    println!(
        "  Apply     {} simulated update, read-back verified",
        v["completed"]
    );
    if v["converged"] == true {
        println!("  Re-plan   0 changes")
    }
    println!("  Drift     Disabled outside MailOps");
    println!(
        "            {} proposed change left for review",
        v["external_drift"].as_array().unwrap().len()
    );
}
