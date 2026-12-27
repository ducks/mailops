use super::*;
use serde_json::Value;
use std::fs;

fn config(text: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("mailops.toml"), text).unwrap();
    d
}
fn report(dir: &TempDir, flags: &[&str], code: i32) -> Value {
    let out = run(dir, &[&["doctor", "--output", "json"][..], flags].concat());
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn catalog_is_offline_and_filters_are_checked() {
    let d = TempDir::new().unwrap();
    let checks = report(&d, &["--list-checks"], 0);
    let checks = checks["checks"].as_array().unwrap();
    let ids: std::collections::BTreeSet<_> =
        checks.iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), checks.len());
    for id in ids {
        let v = report(&d, &["--list-checks", "--check", id], 0);
        assert_eq!(v["checks"].as_array().unwrap().len(), 1);
        assert!(v["checks"][0]["remediation"].is_string());
    }
    report(&d, &["--check", "typo"], 2);
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn offline_isolation_override_strict_and_no_state() {
    let base = format!("{EXAMPLE}\n[health.defaults]\nisolate=true\n");
    let d = config(&base);
    let flags = [
        "--offline",
        "--domain",
        "mail.example.org",
        "--check",
        "routing.isolation",
    ];
    let result = report(&d, &flags, 5);
    assert_eq!(result["summary"]["fail"], 1);
    assert_eq!(result["results"][0]["status"], "fail");
    assert!(result["results"][0]["duration_ms"].is_number());
    assert!(!result.to_string().contains('@'));
    assert!(!d.path().join(".mailops").exists());
    let d =
        config(&(base + "[health.domains.'mail.example.org'.policy]\nallow_to=['example.com']\n"));
    let v = report(&d, &flags, 0);
    assert_eq!(v["summary"]["warn"], 1);
    let detailed = report(&d, &[&flags[..], &["--details", "--strict"]].concat(), 5);
    assert!(detailed.to_string().contains("personal@example.com"));
    report(&d, &["--domain", "other.example.org", "--offline"], 2);
    report(&d, &["--provider", "absent", "--offline"], 2);
    assert_eq!(
        report(&d, &["--category", "dns", "--offline"], 0)["summary"]["skip"],
        4
    );
}

#[test]
fn chains_cycles_and_disabled_targets() {
    // A target can itself be a dynamic alias, even outside the imported subset.
    for (active, destination, code, evidence) in [
        (true, KEY, 5, "1 reaching loops"),
        (false, KEY, 5, "1 missing or unavailable"),
        (true, "terminal@example.net", 0, "1 chains"),
    ] {
        let mut replies = bulk(&format!(
            "{KEY},,true,personal@example.com\r\npersonal@example.com,,{active},{destination}\r\n"
        ));
        replies[0].2 = format!(
            r#"{{"mailboxes":[{{"id":1,"email":"personal@example.com","verified":true}},{{"id":2,"email":"{destination}","verified":true}}]}}"#
        );
        let (url, h) = server(replies);
        let v = report(
            &fixture(&url),
            &["--domain", "mail.example.org", "--check", "routing.aliases"],
            code,
        );
        assert!(
            v["results"][0]["evidence"]
                .as_str()
                .unwrap()
                .contains(evidence),
            "{v}"
        );
        h.join().unwrap();
    }
}

#[test]
fn live_catch_all_and_unexpected_destination_use_one_read_only_inventory() {
    let mut replies = bulk_one(ALIAS, false);
    replies[1].2 = replies[1]
        .2
        .replace("\"catch_all\":false", "\"catch_all\":true");
    let (url, h) = server(replies);
    let d = fixture(&url);
    let path = d.path().join("mailops.toml");
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace("personal@example.com", "other@example.net")
        + "\n[health.defaults]\nallow_catch_all=false\n";
    fs::write(&path, &text).unwrap();
    let v = report(
        &d,
        &[
            "--provider",
            "simplelogin",
            "--check",
            "routing",
            "--details",
        ],
        5,
    );
    assert_eq!(v["summary"]["fail"], 1);
    assert!(
        v.to_string()
            .contains("*@mail.example.org -> personal@example.com")
    );
    assert!(v.to_string().contains("1 unexpected"));
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
    assert!(!d.path().join(".mailops").exists());
    assert!(h.join().unwrap().iter().all(|s| s.starts_with("GET ")));
}

#[test]
fn policy_survives_format_split_and_edit_without_entering_plan() {
    let (url, h) = server(snapshot(ALIAS));
    let d = fixture(&url);
    let path = d.path().join("mailops.toml");
    let text = fs::read_to_string(&path).unwrap()
        + r#"
[health.defaults]
isolate=true
[health.domains."mail.example.org"]
selectors=["dkim1"]
[health.domains."mail.example.org".imap]
host="imap.example.org"
authenticate=true
username_env="TEST_USER"
password_env="TEST_PASS"
"#;
    fs::write(&path, text).unwrap();
    for args in [
        &["fmt"][..],
        &["config", "split", "--yes"],
        &["aliases", "describe", KEY, "Test"],
        &["fmt", "--check"],
    ] {
        let o = run(&d, args);
        assert!(o.status.success(), "{o:?}");
    }
    assert!(fs::read_to_string(&path).unwrap().contains("TEST_PASS"));
    report(&d, &["--check", "routing.isolation", "--offline"], 5);
    let out = run(&d, &["plan", "--out", "private.plan"]);
    assert!(out.status.success(), "{out:?}");
    let plan = fs::read_to_string(d.path().join("private.plan")).unwrap();
    assert!(!plan.contains("TEST_PASS") && !plan.contains("dkim1"));
    h.join().unwrap();
}

#[test]
fn invalid_or_ambiguous_services_rejected_without_secret_output() {
    for bad in [
        "timeout_seconds=0",
        "unexpected=true",
        "[health.domains.'missing.example.org']",
        "[health.domains.'mail.example.org'.smtp]\nhost='smtp.example.org'\npassword='mock-secret'",
        "[health.domains.'mail.example.org'.smtp]\nhost='smtp.example.org'\nauthenticate=true",
        "[health.domains.'mail.example.org'.imap]\nhost='imap.example.org'\nusername_env='TEST'\npassword_env='TEST_PASS'",
    ] {
        let d = config(&format!("{EXAMPLE}\n[health]\n{bad}\n"));
        report(&d, &["--offline"], 2);
    }
}

#[test]
fn identity_only_domain_skips_unsupported_routes_and_expiry_can_be_checked_alone() {
    let d = config(
        r#"version=1
[providers.work]
type="gmail"
api_key_env="MISSING_PROVIDER_KEY"
[health.api_expires_at]
work=1
[health.domains."example.org"]
account="work"
"#,
    );
    let v = report(
        &d,
        &[
            "--domain",
            "example.org",
            "--provider",
            "gmail",
            "--check",
            "routing,auth.imap,auth.smtp",
        ],
        0,
    );
    assert_eq!(v["summary"]["skip"], 6);
    assert_eq!(
        report(&d, &["--check", "auth.expiry"], 5)["summary"]["fail"],
        1
    );
}

#[test]
fn provider_denial_transient_error_and_timeout_are_distinct() {
    for (code, status) in [
        (401, "fail"),
        (403, "fail"),
        (429, "unknown"),
        (503, "unknown"),
    ] {
        let (url, h) = server(vec![("GET /api/v2/mailboxes", code, SECRET.into())]);
        let d = fixture(&url);
        let v = report(&d, &["--check", "auth.api", "--timeout", "1"], 3);
        assert_eq!(v["results"][0]["status"], status);
        assert_eq!(h.join().unwrap().len(), 1);
    }
    let tmp = TempDir::new().unwrap();
    let (url, h) = server(vec![(
        "GET /api/v2/mailboxes",
        0,
        tmp.path().join("marker").display().to_string(),
    )]);
    let v = report(
        &fixture(&url),
        &["--check", "auth.api", "--timeout", "1"],
        3,
    );
    assert_eq!(v["results"][0]["status"], "unknown");
    assert!(
        v["results"][0]["evidence"]
            .as_str()
            .unwrap()
            .contains("timed out")
    );
    h.join().unwrap();
}

#[test]
fn dns_only_uses_mock_resolver_without_api_or_state() {
    use std::os::unix::fs::PermissionsExt;
    let d = config(EXAMPLE);
    let dig = d.path().join("dig");
    fs::write(&dig,"#!/bin/sh\necho ';; status: NOERROR,'\necho 'mail.example.org. 60 IN TXT \"v=spf1 -all\"'\n").unwrap();
    fs::set_permissions(&dig, fs::Permissions::from_mode(0o700)).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(&d)
        .env_clear()
        .env("PATH", d.path())
        .args(["doctor", "--check", "dns.spf", "--json"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["summary"]["pass"], 1);
    assert_eq!(v["results"].as_array().unwrap().len(), 1);
    assert!(!d.path().join(".mailops").exists());
}

#[test]
fn unsupported_domain_checks_skip_before_resolving_a_provider_key() {
    let text = EXAMPLE
        .replace("type = \"simplelogin\"", "type = \"google-workspace\"")
        .replace("SIMPLELOGIN_API_KEY", "MAILOPS_UNSET_DIRECTORY_CREDENTIAL")
        .replace("catch_all = false", "")
        .replace("description = \"General inquiries\"", "");
    let report = report(
        &config(&text),
        &["--check", "routing.verified,routing.catch_all"],
        0,
    );
    assert_eq!(report["summary"]["skip"], 2);
    assert_eq!(report["accounts"]["simplelogin"]["status"], "not requested");
}

#[test]
fn history_tracks_policy_changes_through_outages_and_isolates_schedules() {
    use std::os::unix::fs::PermissionsExt;
    let d = config(&format!(
        "{EXAMPLE}\n[health.domains.'mail.example.org']\nselectors=['one']\n"
    ));
    let dig = d.path().join("dig");
    let check = |records: &str, filter: &str, code: i32| {
        fs::write(
            &dig,
            format!("#!/bin/sh\necho ';; status: NOERROR,'\n{records}\n"),
        )
        .unwrap();
        fs::set_permissions(&dig, fs::Permissions::from_mode(0o700)).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
            .current_dir(&d)
            .env_clear()
            .env("PATH", d.path())
            .args(["doctor", "--check", filter, "--history", "--json"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(code), "{o:?}");
        serde_json::from_slice::<Value>(&o.stdout).unwrap()["history"]["events"].clone()
    };
    let first = "echo 'mail.example.org. 60 IN TXT \"v=spf1 -all\"'";
    let next = "echo 'mail.example.org. 60 IN TXT \"v=spf1 ip4:192.0.2.1 -all\"'";
    assert_eq!(check(first, "dns.spf", 0), serde_json::json!([]));
    assert_eq!(
        check(
            &format!("{first}\necho 'mail.example.org. 60 IN TXT \"unrelated\"'"),
            "dns.spf",
            0
        ),
        serde_json::json!([])
    );
    assert_eq!(check("exit 1", "dns.spf", 3)[0]["status"], "unknown");
    let dm = "echo '_dmarc.mail.example.org. 60 IN TXT \"v=DMARC1; p=reject\"'";
    check(dm, "dns.dmarc", 0);
    assert_eq!(
        check(&dm.replace("reject", "quarantine"), "dns.dmarc", 4)[0]["dns_changed"],
        true
    );
    let key = "echo 'one._domainkey.mail.example.org. 60 IN TXT \"v=DKIM1; k=ed25519; p=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"'";
    check(key, "dns.dkim", 0);
    assert_eq!(
        check(&key.replace("AQEB", "AgIC"), "dns.dkim", 4)[0]["dns_changed"],
        true
    );
    let event = check(next, "dns.spf", 4);
    assert_eq!(event[0]["previous"], "unknown");
    assert_eq!(event[0]["dns_changed"], true);
    assert_eq!(check(next, "dns.spf", 0), serde_json::json!([]));
    for entry in fs::read_dir(d.path().join(".mailops/health")).unwrap() {
        let path = entry.unwrap().path().join("history.json");
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let data = fs::read_to_string(path).unwrap();
        for raw in ["192.0.2.1", "AQEB", "quarantine", "@", "evidence"] {
            assert!(!data.contains(raw));
        }
    }
}

#[test]
fn webhook_requires_explicit_online_opt_in_and_redacts_invalid_urls() {
    let d = config(EXAMPLE);
    for flags in [
        &["--notify"][..],
        &["--history", "--offline"],
        &["--history", "--notify"],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
            .current_dir(&d)
            .env_clear()
            .env("MAILOPS_WEBHOOK_URL", "http://localhost/secret-value")
            .arg("doctor")
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2), "{o:?}");
        assert!(!format!("{o:?}").contains("secret-value"));
    }
    assert!(!d.path().join(".mailops").exists());
}

mod rotation;
