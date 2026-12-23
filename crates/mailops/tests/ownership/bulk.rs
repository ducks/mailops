use super::*;
use serde_json::{Value, json};

const OTHER: &str = "help+shop@mail.example.org";
const DOMAIN: &str = "mail.example.org";

fn two(url: &str) -> TempDir {
    let dir = fixture(url);
    let path = dir.path().join("mailops.toml");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("\n[domains.'mail.example.org'.aliases.'help+shop']\nenabled=true\nmailboxes=['personal']\n");
    std::fs::write(path, text).unwrap();
    dir
}
fn inventory() -> Vec<Reply> {
    let other = ALIAS.replace(KEY, OTHER).replace("\"id\":3", "\"id\":8");
    let dynamic = ALIAS
        .replace(KEY, "dynamic@mail.example.org")
        .replace("\"id\":3", "\"id\":9");
    snapshot(&format!("{ALIAS},{other},{dynamic}"))
}
fn report(dir: &TempDir, args: &[&str]) -> Value {
    let o = run(dir, args);
    assert!(o.status.success(), "{o:?}");
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn offline_selection_is_sorted_exact_and_does_not_create_state() {
    let dir = two("http://127.0.0.1:1");
    let v = report(&dir, &["manage", "--domain", DOMAIN, "--json"]);
    assert_eq!(v["changes"], json!([KEY, OTHER]));
    assert_eq!(v["preview"], true);
    let v = report(
        &dir,
        &[
            "manage",
            "--pattern",
            "h*l*+shop@*",
            "--domain",
            DOMAIN,
            "--json",
        ],
    );
    assert_eq!(v["changes"], json!([OTHER]));
    let v = report(
        &dir,
        &[
            "manage", "--alias", OTHER, "--alias", KEY, "--alias", KEY, "--json",
        ],
    );
    assert_eq!(v["changes"], json!([KEY, OTHER]));
    assert_eq!(
        report(&dir, &["manage", "--pattern", "no-match*", "--json"])["selected"],
        0
    );
    for args in [
        &["manage", "--alias", DOMAIN][..],
        &["manage", "--pattern", ""],
        &["manage", "--domain", "unknown.example.org"],
        &["manage", "--all", "--domain", DOMAIN],
        &["manage", KEY, "--all"],
    ] {
        assert_eq!(run(&dir, args).status.code(), Some(2));
    }
    assert!(!dir.path().join(".mailops").exists());
}

#[test]
fn batch_changes_one_revision_and_preserves_domains_and_dynamic_aliases() {
    let mut replies = vec![snapshot(ALIAS)[1].clone()];
    replies.extend(inventory());
    replies.extend(inventory());
    let (url, h) = server(replies);
    let dir = two(&url);
    assert!(run(&dir, &["config", "split", "--yes"]).status.success());
    let path = dir.path().join("mailops.d/mail.example.org.toml");
    let original = std::fs::read(&path).unwrap();
    assert!(run(&dir, &["manage", DOMAIN]).status.success());
    let args = ["manage", "--domain", DOMAIN, "--yes", "--json"];
    let v = report(&dir, &args);
    assert_eq!(v["changes"], json!([KEY, OTHER]));
    assert_eq!(v["preview"], false);
    let state = local_state(&dir);
    assert_eq!(state["ownership_revision"], 2);
    assert_eq!(state["managed"].as_object().unwrap().len(), 3);
    assert_eq!(state["managed"][OTHER]["id"], "8");
    assert_eq!(report(&dir, &args)["unchanged"], 2);
    assert_eq!(local_state(&dir), state);
    assert!(h.join().unwrap().iter().all(|s| s.starts_with("GET ")));
    assert_eq!(
        report(&dir, &["unmanage", "--all", "--json"])["selected"],
        2
    );
    assert_eq!(local_state(&dir), state);
    assert_eq!(
        report(
            &dir,
            &["unmanage", "--pattern", "*+shop@*", "--yes", "--json"]
        )["changes"],
        json!([OTHER])
    );
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_eq!(
        report(&dir, &["unmanage", "--all", "--yes", "--json"])["changes"],
        json!([KEY])
    );
    let released = local_state(&dir);
    assert_eq!(released["managed"].as_object().unwrap().len(), 1);
    assert_eq!(released["managed"][DOMAIN]["id"], "4");
    assert_eq!(released["ownership_revision"], 4);
}

#[test]
fn missing_last_alias_does_not_partially_bind_the_first() {
    let (url, h) = server(snapshot(ALIAS));
    let dir = two(&url);
    let o = run(&dir, &["manage", "--all", "--yes"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(!dir.path().join(".mailops/mailops.toml.json").exists());
    h.join().unwrap();
}

#[test]
fn remote_id_change_aborts_the_entire_batch() {
    let mut script = lookup_alias();
    script.extend(snapshot(&ALIAS.replace("\"id\":3", "\"id\":7")));
    let (url, h) = server(script);
    let dir = two(&url);
    assert!(run(&dir, &["manage", KEY]).status.success());
    let old = local_state(&dir);
    assert_eq!(
        run(&dir, &["manage", "--all", "--yes"]).status.code(),
        Some(1)
    );
    assert_eq!(local_state(&dir), old);
    h.join().unwrap();
}

#[test]
fn second_account_failure_does_not_commit_valid_first_account() {
    let (url, h) = server(snapshot(ALIAS));
    let (broken, failed) = server(vec![("GET /api/v2/mailboxes", 403, SECRET.into())]);
    let dir = fixture(&url);
    let path = dir.path().join("mailops.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        path,
        format!(
            r#"{text}
[providers.work]
type="simplelogin"
api_key_env="SIMPLELOGIN_API_KEY"
base_url="{broken}"
[mailboxes.work]
provider="work"
address="work@example.org"
[domains."other.example.org"]
provider="work"
[domains."other.example.org".aliases.hello]
enabled=true
mailboxes=["work"]
"#
        ),
    )
    .unwrap();
    assert_eq!(
        run(&dir, &["manage", "--all", "--yes"]).status.code(),
        Some(3)
    );
    assert!(!dir.path().join(".mailops/mailops.toml.json").exists());
    h.join().unwrap();
    failed.join().unwrap();
}
