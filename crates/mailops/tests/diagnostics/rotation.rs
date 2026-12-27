use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const CONFIG: &str = r#"version = 1
[providers.alerts]
type = "ses"
region = "us-west-2"
[[senders.alerts]]
kind = "domain"
domain = "alerts.example.org"
[health.domains."alerts.example.org"]
selectors = ["s1"]
"#;
const KEY: &str = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
const OWNER: &str = "s1._domainkey.alerts.example.org.";
const CHECK: &[&str] = &[
    "doctor",
    "--domain",
    "alerts.example.org",
    "--check",
    "dns.dkim",
    "--history",
];

fn invoke(d: &TempDir, records: &str, args: &[&str], code: i32) -> String {
    scripted(
        d,
        &format!("echo ';; status: NOERROR,'\necho '{records}'"),
        args,
        code,
    )
}
fn scripted(d: &TempDir, script: &str, args: &[&str], code: i32) -> String {
    let dig = d.path().join("dig");
    fs::write(
        &dig,
        format!("#!/bin/sh\necho \"$8 ${{10}}\" >> queries\n{script}\n"),
    )
    .unwrap();
    fs::set_permissions(&dig, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(d)
        .env_clear()
        .env("PATH", d.path())
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}
fn check(d: &TempDir, records: &str, code: i32) -> Value {
    serde_json::from_str(&invoke(d, records, &[CHECK, &["--json"]].concat(), code)).unwrap()
}
fn alias(target: &str) -> String {
    format!(
        "{OWNER} 300 IN CNAME {target}.provider.example.\n{target}.provider.example. 300 IN TXT \"{KEY}\""
    )
}
#[test]
fn healthy_delegation_change_once() {
    let d = config(CONFIG);
    for (target, code) in [("old", 0), ("new", 4), ("new", 0)] {
        let report = check(&d, &alias(target), code);
        assert!(!report.to_string().contains("provider.example"));
        assert!(!report.to_string().contains("11qY"));
        let events = &report["history"]["events"];
        println!(
            "exit={} status={} events={events}",
            report["exit_code"], report["results"][0]["status"]
        );
        assert_eq!(report["results"][0]["status"], "pass");
        if code == 4 {
            assert_eq!(events[0]["dns_changed"], true);
            assert_eq!(
                events[0]["selectors"]["s1"]["changes"],
                json!(["delegation_changed"])
            );
            assert_eq!(events[0]["selectors"]["s1"]["key"], "unchanged");
        } else {
            assert_eq!(events, &json!([]));
        }
    }
    assert_eq!(
        fs::read_to_string(d.path().join("queries")).unwrap(),
        format!("{OWNER} TXT\n").repeat(3)
    );
}

fn direct() -> String {
    format!("{OWNER} 1 IN TXT \"{KEY}\"")
}
fn history(d: &TempDir) -> std::path::PathBuf {
    fs::read_dir(d.path().join(".mailops/health"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("history.json")
}
#[test]
fn path_key_and_record_are_independent() {
    let d = config(CONFIG);
    let changed = KEY.replace("11qY", "11qy");
    let hops = |name: &str| {
        format!(
            "final.example. 60 IN TXT \"{KEY}\"\n{name}.example. 1 IN CNAME final.example.\n{OWNER} 2 IN CNAME {name}.example."
        )
    };
    check(&d, &direct(), 0);
    let first = hops("old");
    for (rows, changes) in [
        (first.clone(), json!(["delegation_changed"])),
        (hops("new"), json!(["delegation_changed"])),
        (direct(), json!(["delegation_changed"])),
        (direct().replace(KEY, &changed), json!(["key_changed"])),
        (alias("old"), json!(["delegation_changed", "key_changed"])),
        (
            alias("old").replace(KEY, &format!("{KEY}; t=s")),
            json!(["record_changed"]),
        ),
    ] {
        let report = check(&d, &rows, 4);
        let event = &report["history"]["events"][0]["selectors"]["s1"];
        assert_eq!(event["changes"], changes);
        if rows == first {
            let normalized = format!(
                "{} 500 IN CNAME OLD.Example\nother.example. 1 IN TXT \"junk\"\nold.example 300 IN CNAME Final.EXAMPLE\nFINAL.EXAMPLE 10 IN TXT \"{}\"",
                OWNER.to_uppercase(),
                KEY.replace("p=", "p=\" \"")
            );
            assert_eq!(check(&d, &normalized, 0)["history"]["events"], json!([]));
        }
    }
    let data = fs::read_to_string(history(&d)).unwrap();
    for private in ["provider.example", "final.example", "11qY", "DKIM1"] {
        assert!(!data.contains(private));
    }
    assert!(data.contains("delegation_changed"));
}

#[test]
fn absence_revocation_and_bad_records() {
    let d = config(CONFIG);
    check(&d, &direct(), 0);
    let missing = ";; flags: qr; QUERY: 1, ANSWER: 0,";
    let partial = format!("{OWNER} 1 IN CNAME incomplete.example.");
    let unknown = check(&d, &partial, 3);
    assert_eq!(unknown["history"]["events"][0]["dns_changed"], false);
    assert_eq!(
        unknown["results"][0]["selectors"]["s1"]["validation"],
        "unknown"
    );
    for (rows, code, state, change) in [
        (missing.to_owned(), 5, "missing", "selector_missing"),
        (direct(), 4, "valid", "selector_restored"),
        (
            format!("{OWNER} 1 IN TXT \"p=\""),
            5,
            "revoked",
            "record_changed",
        ),
        (
            format!("{OWNER} 1 IN TXT \"p=bad\""),
            5,
            "invalid",
            "record_changed",
        ),
        (
            format!("{}\n{OWNER} 1 IN TXT \"p=\"", direct()),
            5,
            "multiple",
            "record_changed",
        ),
    ] {
        let report = check(&d, &rows, code);
        let event = &report["history"]["events"][0]["selectors"]["s1"];
        assert_eq!(event["validation"], state);
        assert_eq!(event["changes"], json!([change]));
        assert_eq!(event["key"], "unknown");
    }
}

#[test]
fn detailed_output_and_literal_diff() {
    let d = config(CONFIG);
    let plain = invoke(&d, &alias("old"), &CHECK[..CHECK.len() - 1], 0);
    assert!(!plain.contains("provider.example"));
    assert!(!d.path().join(".mailops").exists());
    check(&d, &alias("old"), 0);
    let details = invoke(&d, &alias("new"), &[CHECK, &["--details"]].concat(), 4);
    assert!(
        details.contains("s1  delegation changed · public key unchanged"),
        "{details}"
    );
    assert!(details.contains("new.provider.example"));
    fs::write(d.path().join("expected.json"),json!([{"name":OWNER.trim_end_matches('.'),"type":"CNAME","value":"old.provider.example."}]).to_string()).unwrap();
    for (target, code) in [("old", 0), ("new", 4)] {
        let out = invoke(
            &d,
            &alias(target),
            &[
                "dns",
                "diff",
                "alerts.example.org",
                "--file",
                "expected.json",
                "--json",
            ],
            code,
        );
        let report: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            report["observed"][0]["value"],
            format!("{target}.provider.example.")
        );
    }
}

#[test]
fn partial_timeout_keeps_each_last_comparable_sample() {
    let d = config(&CONFIG.replace("[\"s1\"]", "[\"s1\",\"s2\"]"));
    // Keep dig isolated while allowing the timeout fixture to run on Nix.
    let sleep = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|dir| dir.join("sleep"))
        .find(|path| path.is_file())
        .unwrap();
    std::os::unix::fs::symlink(sleep, d.path().join("sleep")).unwrap();
    let second = direct().replace("s1.", "s2.");
    let first = direct();
    check(&d, &format!("{first}\n{second}"), 0);
    let rotated = first.replace("11qY", "11qy");
    for change_second in [false, true] {
        let script = format!(
            "if [ \"$8\" = s2._domainkey.alerts.example.org. ]; then exec sleep 10; fi\necho ';; status: NOERROR,\n{rotated}'"
        );
        let output = scripted(
            &d,
            &script,
            &[CHECK, &["--json", "--timeout", "1"]].concat(),
            3,
        );
        let report: Value = serde_json::from_str(&output).unwrap();
        let event = &report["history"]["events"][0];
        assert_eq!(
            report["results"][0]["selectors"]["s2"]["validation"],
            "unknown"
        );
        assert_eq!(event["selector_validation"]["s2"], "unknown");
        assert_eq!(event["dns_changed"], !change_second);
        if !change_second {
            assert_eq!(event["selectors"]["s1"]["changes"], json!(["key_changed"]));
        }
        let rows = format!(
            "{rotated}\n{}",
            if change_second {
                second.replace("11qY", "11qy")
            } else {
                second.clone()
            }
        );
        let recovery = check(&d, &rows, if change_second { 4 } else { 0 });
        let event = &recovery["history"]["events"][0];
        assert_eq!(event["dns_changed"], change_second);
        if change_second {
            assert_eq!(event["selectors"]["s2"]["changes"], json!(["key_changed"]));
        }
        assert_eq!(check(&d, &rows, 0)["history"]["events"], json!([]));
    }
}

#[test]
fn effective_selector_set_changes_are_separate() {
    let d = config(CONFIG);
    let rows = format!("{}\n{}", direct(), direct().replace("s1.", "s2."));
    check(&d, &rows, 0);
    for (selectors, code) in [("['s1','s2']", 4), ("['s2','s1']", 0), ("['s2']", 4)] {
        fs::write(
            d.path().join("mailops.toml"),
            CONFIG.replace("[\"s1\"]", selectors),
        )
        .unwrap();
        let report = check(&d, &rows, code);
        let events = &report["history"]["events"];
        if code == 4 {
            assert_eq!(events[0]["selector_set_changed"], true);
            assert!(events[0].get("selectors").is_none());
        } else {
            assert_eq!(events, &json!([]));
        }
    }
}

#[test]
fn same_selector_is_scoped_by_account_and_sending_domain() {
    let d = config(&format!(
        "{CONFIG}
[providers.second]
type='postmark'
[[senders.second]]
kind='domain'
domain='alerts.example.org'
[[senders.alerts]]
kind='domain'
domain='orders.example.org'
dkim_selectors=['s1']
"
    ));
    let run = |target: &str, code| {
        let script = format!(
            r#"echo ';; status: NOERROR,'
if [ "$8" = s1._domainkey.orders.example.org. ]; then
    echo '{}'
elif [ -f first ]; then
    echo '{}'
else
    echo seen > first
    echo '{}'
fi"#,
            direct().replace("alerts.", "orders."),
            alias(target),
            alias("first")
        );
        let output = scripted(
            &d,
            &script,
            &["doctor", "--check", "dns.dkim", "--history", "--json"],
            code,
        );
        fs::remove_file(d.path().join("first")).unwrap();
        let report: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(report["summary"]["pass"], 3);
        report["history"]["events"].clone()
    };
    assert_eq!(run("original", 0), json!([]));
    let events = run("changed", 4);
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["account"], "second");
    assert_eq!(events[0]["domain"], "alerts.example.org");
    assert_eq!(run("changed", 0), json!([]));
}

#[test]
fn v1_baseline_compares_resolved_data_even_after_an_unknown_upgrade() {
    for drift in [false, true] {
        let d = config(CONFIG);
        check(&d, &direct(), 0);
        let path = history(&d);
        let mut old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        old["latest"][0]
            .as_object_mut()
            .unwrap()
            .remove("selectors");
        // Original digest of [(lowercase owner, sorted unique TXT values)].
        assert_eq!(
            old["latest"][0]["fingerprint"],
            "A4O4HcWOpHsKNoqDMFKHeocAMDxEo1NTTknqkjCt-hI"
        );
        fs::write(&path, old.to_string()).unwrap();
        if drift {
            check(&d, &format!("{OWNER} 1 IN CNAME partial.example."), 3);
        }
        let rows = if drift {
            alias("new").replace("11qY", "11qy")
        } else {
            alias("new")
        };
        let report = check(&d, &rows, if drift { 4 } else { 0 });
        let events = &report["history"]["events"];
        if drift {
            assert_eq!(events[0]["resolved_data_changed"], true);
            assert!(events[0].get("selectors").is_none());
        } else {
            assert_eq!(events, &json!([]));
        }
        assert_eq!(check(&d, &rows, 0)["history"]["events"], json!([]));
    }
}

#[test]
fn an_early_query_failure_does_not_hide_a_later_rotation() {
    let d = config(&CONFIG.replace("[\"s1\"]", "[\"s1\",\"s2\"]"));
    let second = alias("old").replace("s1.", "s2.");
    let rows = format!("{}\n{second}", direct());
    check(&d, &rows, 0);
    let script = format!(
        "if [ \"$8\" = {OWNER} ]; then echo ';; status: SERVFAIL,'; exit 0; fi\necho ';; status: NOERROR,\n{}'",
        second.replace("old.", "new.")
    );
    let output = scripted(&d, &script, &[CHECK, &["--json"]].concat(), 3);
    let report: Value = serde_json::from_str(&output).unwrap();
    let event = &report["history"]["events"][0];
    assert_eq!(event["selector_validation"]["s1"], "unknown");
    assert_eq!(
        event["selectors"]["s2"]["changes"],
        json!(["delegation_changed"])
    );
    let recovery = check(&d, &rows.replace("old.", "new."), 0);
    assert_eq!(recovery["history"]["events"][0]["dns_changed"], false);
}
