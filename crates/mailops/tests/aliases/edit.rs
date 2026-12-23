use super::*;
use std::{fs, os::unix::fs::PermissionsExt};

fn success(dir: &TempDir, args: &[&str]) -> String {
    let out = run(dir, args);
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn handwritten_edits_are_local_and_preserve_comments() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("mailops.toml");
    let original = EXAMPLE.replace("enabled = true", "# keep this\nenabled = true # inline")
        + "\n[mailboxes.work]\nprovider = 'simplelogin'\naddress = 'work@example.com'\n";
    fs::write(&root, &original).unwrap();
    let preview = success(&dir, &["aliases", "disable", KEY, "--dry-run", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&preview).unwrap();
    assert_eq!(json["before"]["enabled"], true);
    assert_eq!(json["after"]["enabled"], false);
    assert_eq!(json["written"], false);
    assert_eq!(fs::read_to_string(&root).unwrap(), original);
    success(&dir, &["aliases", "disable", KEY]);
    assert_eq!(
        fs::read_to_string(&root).unwrap(),
        original.replace("enabled = true", "enabled = false")
    );
    assert_eq!(root.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    success(&dir, &["aliases", "enable", KEY]);
    assert_eq!(fs::read_to_string(&root).unwrap(), original);
    let new = "dev.ops+test@mail.example.org";
    success(
        &dir,
        &[
            "aliases",
            "add",
            new,
            "--mailbox",
            "work",
            "--mailbox",
            "personal",
            "--description",
            "Team \"A\"",
        ],
    );
    let added = fs::read_to_string(&root).unwrap();
    assert!(added.contains("create_if_missing = true"));
    assert!(
        success(
            &dir,
            &[
                "aliases",
                "route",
                new,
                "--mailbox",
                "personal",
                "--mailbox",
                "work"
            ]
        )
        .contains("Unchanged")
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), added);
    let replaced = success(
        &dir,
        &["aliases", "route", new, "--mailbox", "personal", "--json"],
    );
    let json: serde_json::Value = serde_json::from_str(&replaced).unwrap();
    assert_eq!(json["after"]["mailboxes"], serde_json::json!(["personal"]));
    assert_eq!(json["after"]["description"], "Team \"A\"");
    success(&dir, &["aliases", "describe", new, ""]);
    assert!(
        fs::read_to_string(&root)
            .unwrap()
            .contains("description = \"\"")
    );
    success(&dir, &["aliases", "remove", new]);
    assert!(!fs::read_to_string(&root).unwrap().contains("dev.ops"));
    success(&dir, &["validate"]);
    assert!(!dir.path().join(".mailops").exists());
}

#[test]
fn invalid_edits_leave_the_file_intact() {
    let dir = fixture("http://127.0.0.1:1");
    let path = dir.path().join("mailops.toml");
    let text = fs::read_to_string(&path).unwrap()
        + "\n[providers.other]\ntype='simplelogin'\napi_key_env='OTHER_KEY'\n[mailboxes.other]\nprovider='other'\naddress='other@example.com'\n";
    fs::write(&path, &text).unwrap();
    success(&dir, &["validate"]);
    for args in [
        &["aliases", "add", KEY, "--mailbox", "personal"][..],
        &[
            "aliases",
            "add",
            "BAD@mail.example.org",
            "--mailbox",
            "personal",
        ],
        &[
            "aliases",
            "add",
            "user@unknown.example.org",
            "--mailbox",
            "personal",
        ],
        &["aliases", "route", KEY, "--mailbox", "missing"],
        &["aliases", "route", KEY, "--mailbox", "other"],
        &[
            "aliases",
            "route",
            KEY,
            "--mailbox",
            "personal",
            "--mailbox",
            "personal",
        ],
        &["aliases", "remove", "absent@mail.example.org"],
    ] {
        assert_eq!(run(&dir, args).status.code(), Some(2), "{args:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
    let restricted = EXAMPLE
        .replace("type = \"simplelogin\"", "type = \"addyio\"")
        .replace("catch_all = false", "");
    fs::write(&path, &restricted).unwrap();
    success(&dir, &["validate"]);
    assert_eq!(
        run(
            &dir,
            &[
                "aliases",
                "add",
                "new@mail.example.org",
                "--mailbox",
                "personal"
            ]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), restricted);
}

#[test]
fn split_edit_produces_reviewable_plan_without_changing_ownership() {
    let (url, h) = server(manage_then_observe(1));
    let dir = fixture(&url);
    success(&dir, &["manage", KEY]);
    let state = local_state(&dir);
    success(&dir, &["config", "split", "--yes"]);
    let root = dir.path().join("mailops.toml");
    let original = fs::read(&root).unwrap();
    let part = dir.path().join("mailops.d/mail.example.org.toml");
    success(&dir, &["aliases", "describe", KEY, "New note"]);
    assert!(fs::read_to_string(&part).unwrap().contains("New note"));
    success(&dir, &["fmt", "--check"]);
    let plan = success(&dir, &["plan"]);
    assert!(
        plan.contains("1 change") && plan.contains("New note"),
        "{plan}"
    );
    h.join().unwrap();
    success(&dir, &["aliases", "remove", KEY]);
    assert!(!fs::read_to_string(&part).unwrap().contains("hello"));
    assert_eq!(fs::read(&root).unwrap(), original);
    assert_eq!(local_state(&dir), state);
}

#[test]
fn first_alias_respects_lock_and_nondefault_config() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("custom.toml");
    let original = EXAMPLE.split("[domains.").next().unwrap().to_owned()
        + "[domains]\n\"mail.example.org\" = {provider='simplelogin'}\n";
    fs::write(&path, &original).unwrap();
    let args = [
        "--config",
        "custom.toml",
        "aliases",
        "add",
        KEY,
        "--mailbox",
        "personal",
    ];
    let lock = fs::File::open(&path).unwrap();
    lock.try_lock().unwrap();
    assert!(!run(&dir, &args).status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    drop(lock);
    success(&dir, &args);
    assert!(fs::read_to_string(&path).unwrap().contains("hello"));
    success(&dir, &["--config", "custom.toml", "validate"]);
    assert!(!dir.path().join("mailops.toml").exists());
}
