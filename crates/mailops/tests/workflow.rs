#[path = "providers/cloudflare.rs"]
mod cloudflare;
use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Output},
    thread,
};
use tempfile::TempDir;
#[path = "providers/stalwart.rs"]
mod stalwart;
const EXAMPLE: &str = include_str!("inspect.toml");
const BOXES: &str = r#"{"mailboxes":[{"id":1,"email":"personal@example.com","verified":true}]}"#;
const DOMAINS: &str = r#"[{"id":4,"domain_name":"mail.example.org","catch_all":false,"is_verified":true,"mailboxes":[{"id":1,"email":"personal@example.com"}]}]"#;
const ALIAS: &str = r#"{"id":3,"email":"hello@mail.example.org","enabled":true,"note":"General inquiries","mailboxes":[{"id":1,"email":"personal@example.com"}],"latest_activity":{"contact":{"email":"private@example.org"}}}"#;
const SECRET: &str = "mock-secret";
fn run(dir: &TempDir, args: &[&str]) -> Output {
    let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(dir)
        .env("SIMPLELOGIN_API_KEY", SECRET)
        .env("ADDYIO_API_KEY", "mock-bearer")
        .env("CLOUDFLARE_API_TOKEN", "mock-bearer")
        .env("STALWART_API_TOKEN", "mock-bearer")
        .env("FASTMAIL_API_TOKEN", "mock-bearer")
        .env("GOOGLE_WORKSPACE_ACCESS_TOKEN", "mock-bearer")
        .env("GMAIL_ACCESS_TOKEN", "mock-bearer")
        .env("MICROSOFT365_ACCESS_TOKEN", "mock-bearer")
        .env("PROTON_SCIM_TOKEN", "mock-bearer")
        .args(args)
        .output()
        .unwrap();
    for bytes in [&o.stdout, &o.stderr] {
        let s = String::from_utf8_lossy(bytes);
        assert!(
            !s.contains("mock-bearer") && !s.contains(SECRET) && !s.contains("private@example.org")
        );
    }
    o
}
#[path = "providers/transactional.rs"]
mod transactional;
type Reply = (&'static str, u16, String);
fn snapshot(alias: &str) -> Vec<Reply> {
    vec![
        ("GET /api/v2/mailboxes", 200, BOXES.into()),
        (
            "GET /api/custom_domains",
            200,
            format!(r#"{{"custom_domains":{DOMAINS}}}"#),
        ),
        (
            "GET /api/v2/aliases?page_id=0",
            200,
            format!(r#"{{"aliases":[{alias}]}}"#),
        ),
        (
            "GET /api/v2/aliases?page_id=1",
            200,
            r#"{"aliases":[]}"#.into(),
        ),
    ]
}
fn lookup_alias() -> Vec<Reply> {
    vec![snapshot(ALIAS)[2].clone()]
}
fn manage_then_observe(count: usize) -> Vec<Reply> {
    let mut script = lookup_alias();
    for _ in 0..count {
        script.extend(snapshot(ALIAS));
    }
    script
}
const CSV_HEADER: &str = "alias,note,enabled,mailboxes\r\n";
fn bulk(rows: &str) -> Vec<Reply> {
    let mut replies = snapshot(ALIAS);
    replies.truncate(2);
    replies.push((
        "GET /api/export/aliases",
        200,
        format!("{CSV_HEADER}{rows}"),
    ));
    replies
}
fn bulk_one(alias: &str, managed: bool) -> Vec<Reply> {
    let a: serde_json::Value = serde_json::from_str(alias).unwrap();
    let mut replies = bulk(&format!(
        "hello@mail.example.org,{},{},personal@example.com\r\n",
        a["note"].as_str().unwrap(),
        a["enabled"]
    ));
    if managed {
        replies.extend(snapshot(alias).into_iter().skip(2))
    }
    replies
}
fn server(replies: Vec<Reply>) -> (String, thread::JoinHandle<Vec<String>>) {
    authenticated_server(replies, "authentication: mock-secret")
}
fn bearer(replies: Vec<Reply>) -> (String, thread::JoinHandle<Vec<String>>) {
    authenticated_server(replies, "authorization: bearer mock-bearer")
}
fn authenticated_server(
    replies: Vec<Reply>,
    auth: &'static str,
) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let mut requests = vec![];
        for (path, status, data) in replies {
            let data = data.replace(
                "FIXTURE_ORIGIN",
                &format!("http://{}", listener.local_addr().unwrap()),
            );
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0; 16384];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(request.starts_with(path), "{request}");
            assert!(request.to_lowercase().contains(auth));
            if status == 0 {
                // Keep the connection open until the child is killed.
                std::fs::write(data, b"received").unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let _ = stream.read(&mut buf);
                continue;
            }
            requests.push(request);
            let delay = if path.contains("page_id") || path.ends_with("toggle") {
                1
            } else {
                120
            };
            write!(stream,"HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nRetry-After: {delay}\r\n\r\n{data}",data.len()).unwrap();
        }
        requests
    });
    (url, handle)
}
fn fixture(url: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("mailops.toml"),
        EXAMPLE.replace("type =", &format!("base_url = \"{url}\"\ntype =")),
    )
    .unwrap();
    dir
}
#[test]
fn paginated_inspection() {
    for (command, needle) in [
        ("aliases", "hello@"),
        ("domains", "catch_all"),
        ("mailboxes", "verified"),
    ] {
        let (url, h) = server(snapshot(ALIAS));
        let o = run(&fixture(&url), &[command, "list", "--json"]);
        assert!(o.status.success(), "{o:?}");
        assert!(String::from_utf8_lossy(&o.stdout).contains(needle));
        h.join().unwrap();
    }
}
#[test]
fn auth_rate_limit_and_redaction() {
    for (code, needle) in [(401, "authentication"), (429, "120 seconds"), (500, "500")] {
        let (url, h) = server(vec![("GET /api/v2/mailboxes", code, SECRET.into())]);
        let o = run(&fixture(&url), &["aliases", "list", "--json"]);
        assert_eq!(o.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&o.stdout).contains(needle));
        h.join().unwrap();
    }
}
#[test]
fn strict_validation() {
    let d = TempDir::new().unwrap();
    assert!(run(&d, &["init"]).status.success());
    assert!(!run(&d, &["init"]).status.success());
    assert!(run(&d, &["validate"]).status.success());
    for bad in [
        EXAMPLE.replace("version = 1", "version = 2"),
        EXAMPLE.replace("mail.example", "-mail.example"),
        EXAMPLE.replace("[\"personal\"]", "[\"missing\"]"),
        EXAMPLE.replace("enabled", "oops"),
        EXAMPLE.replace("personal@example.com", "hello@mail.example.org"),
        EXAMPLE
            .replace("api_key_env", "api_key")
            .replace("SIMPLELOGIN_API_KEY", SECRET),
        EXAMPLE.replace("type = \"simplelogin\"", "type = \"unknown\""),
    ] {
        std::fs::write(d.path().join("mailops.toml"), bad).unwrap();
        assert_eq!(run(&d, &["validate"]).status.code(), Some(2));
    }
}
#[test]
fn discovery_round_trip_and_ownership() {
    let mut replies = bulk_one(ALIAS, false);
    replies.extend(snapshot(ALIAS));
    replies.extend(bulk_one(ALIAS, false));
    replies.extend(manage_then_observe(1));
    let (url, h) = server(replies);
    let dir = TempDir::new().unwrap();
    let args = [
        "import",
        "--provider",
        "simplelogin",
        "--base-url",
        &url,
        "--alias",
        "hello@mail.example.org",
    ];
    let o = run(&dir, &args);
    assert!(o.status.success(), "{o:?}");
    assert!(!run(&dir, &args).status.success());
    let path = dir.path().join("mailops.toml");
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(!raw.contains(SECRET) && !raw.contains("private@"));
    assert!(run(&dir, &["validate"]).status.success());
    let o = run(&dir, &["plan", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let p: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(p["drift"], false);
    assert_eq!(p["managed"], 0);
    std::fs::write(&path, raw.replace("enabled = true", "enabled = false")).unwrap();
    assert_eq!(run(&dir, &["drift"]).status.code(), Some(4));
    assert!(
        run(&dir, &["manage", "hello@mail.example.org"])
            .status
            .success()
    );
    let o = run(&dir, &["plan", "--out", "review.plan", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let p: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(p["actions"][0]["operation"], "toggle");
    h.join().unwrap();
}
const KEY: &str = "hello@mail.example.org";
fn prepare_toggle(dir: &TempDir) {
    let o = run(dir, &["manage", KEY]);
    assert!(o.status.success(), "{o:?}");
    let path = dir.path().join("mailops.toml");
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("enabled = true", "enabled = false");
    std::fs::write(path, text).unwrap();
    let o = run(dir, &["plan", "--out", "review.plan"]);
    assert!(o.status.success(), "{o:?}");
}
#[test]
fn lost_toggle_response_is_reconciled_once_and_rerun_is_empty() {
    let off = ALIAS.replace("true", "false");
    let mut script = manage_then_observe(3);
    script.extend([
        ("GET /api/aliases/3", 200, ALIAS.into()),
        ("POST /api/aliases/3/toggle", 502, SECRET.into()),
        ("GET /api/aliases/3", 200, off.clone()),
    ]);
    script.extend(snapshot(&off));
    script.extend(bulk_one(&off, true));
    script.extend(snapshot(&off).repeat_with_more(1));
    let (url, h) = server(script);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    for args in [
        &["apply", "review.plan", "--yes"][..],
        &["drift"],
        &["plan", "--out", "empty.plan"],
        &["apply", "empty.plan", "--yes"],
    ] {
        let o = run(&dir, args);
        assert!(o.status.success(), "{args:?} {o:?}");
    }
    let requests = h.join().unwrap();
    assert_eq!(requests.iter().filter(|s| s.starts_with("POST")).count(), 1);
}
trait ExtendScript {
    fn repeat_with_more(self, n: usize) -> Self;
}
impl ExtendScript for Vec<Reply> {
    fn repeat_with_more(mut self, n: usize) -> Self {
        let first = self.clone();
        for _ in 0..n {
            self.extend(first.clone())
        }
        self
    }
}
#[test]
fn stale_plan_stops_before_write() {
    let mut replies = manage_then_observe(1);
    replies.extend(snapshot(&ALIAS.replace("General", "Changed")));
    let (url, h) = server(replies);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    let o = run(&dir, &["apply", "review.plan", "--yes"]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("stale plan"));
    h.join().unwrap();
}
#[test]
fn uncertain_toggle_requires_explicit_recovery() {
    let mut script = manage_then_observe(3);
    script.extend([
        ("GET /api/aliases/3", 200, ALIAS.into()),
        ("POST /api/aliases/3/toggle", 500, SECRET.into()),
        ("GET /api/aliases/3", 500, SECRET.into()),
    ]);
    script.extend(snapshot(ALIAS).repeat_with_more(1));
    let (url, h) = server(script);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    let apply = ["apply", "review.plan", "--yes"];
    assert_eq!(run(&dir, &apply).status.code(), Some(3));
    let path = dir.path().join(".mailops/mailops.toml.json");
    let state = std::fs::read_to_string(&path).unwrap();
    assert!(state.contains("uncertain") && !state.contains(SECRET));
    for command in ["manage", "unmanage"] {
        let batch = run(&dir, &[command, "--all", "--yes"]);
        assert_eq!(batch.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&batch.stderr).contains("recover"));
        let o = run(&dir, &[command, KEY]);
        assert_eq!(o.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&o.stderr).contains("recover"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), state);
    }
    assert_eq!(run(&dir, &apply).status.code(), Some(1));
    assert!(
        run(&dir, &["recover", KEY, "--acknowledge"])
            .status
            .success()
    );
    assert_eq!(run(&dir, &apply).status.code(), Some(2));
    h.join().unwrap();
}
#[test]
fn update_routes_and_note_only() {
    let boxes = BOXES.replace(
        "}]",
        r#"},{"id":2,"email":"backup@example.net","verified":true}]"#,
    );
    let changed = ALIAS
        .replace("General", "Updated")
        .replace("}]", r#"},{"id":2,"email":"backup@example.net"}]"#);
    let mut replies = manage_then_observe(3);
    replies.push(("PATCH /api/aliases/3", 200, "{}".into()));
    replies.extend(snapshot(&changed));
    for (path, _, body) in &mut replies {
        if path.ends_with("mailboxes") {
            body.clone_from(&boxes)
        }
    }
    let (url, h) = server(replies);
    let dir = fixture(&url);
    assert!(run(&dir, &["manage", KEY]).status.success());
    let path = dir.path().join("mailops.toml");
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("General", "Updated")
        .replace("[\"personal\"]", "[\"personal\",\"backup\"]");
    std::fs::write(
        path,
        format!("{text}\n[mailboxes.backup]\nprovider='simplelogin'\naddress='backup@example.net'"),
    )
    .unwrap();
    assert!(run(&dir, &["plan", "--out", "edit.plan"]).status.success());
    let o = run(&dir, &["apply", "edit.plan", "--yes"]);
    assert!(o.status.success(), "{o:?}");
    let requests = h.join().unwrap();
    let patch = requests.iter().find(|r| r.starts_with("PATCH")).unwrap();
    let body: serde_json::Value =
        serde_json::from_str(patch.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"note":"Updated inquiries","mailbox_ids":[2,1]})
    );
}
#[test]
fn create_uses_exact_signed_suffix_and_persists_ownership() {
    let mut empty = snapshot("");
    empty.pop();
    let options=("GET /api/v5/alias/options",200,r#"{"can_create":true,"suffixes":[{"suffix":"@mail.example.org","signed_suffix":"signed","is_custom":true}]}"#.to_string());
    let mut replies = empty.clone();
    replies.extend(empty.clone());
    replies.push(options.clone());
    replies.extend(empty);
    replies.push(options);
    replies.push(("POST /api/v3/alias/custom/new", 201, ALIAS.into()));
    replies.extend(snapshot(ALIAS));
    replies.extend(bulk_one(ALIAS, true));
    let (url, h) = server(replies);
    let dir = fixture(&url);
    let path = dir.path().join("mailops.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    std::fs::write(path, format!("{config}\ncreate_if_missing = true\n")).unwrap();
    assert!(run(&dir, &["plan", "--out", "new.plan"]).status.success());
    let o = run(&dir, &["apply", "new.plan", "--yes"]);
    assert!(o.status.success(), "{o:?}");
    let o = run(&dir, &["drift", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["managed"], 1);
    let requests = h.join().unwrap();
    let post = requests.iter().find(|r| r.starts_with("POST")).unwrap();
    assert!(post.contains("\"signed_suffix\":\"signed\"") && post.contains("\"mailbox_ids\":[1]"));
}

#[test]
fn killed_after_dispatch_leaves_private_journal_and_blocks_replay() {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };
    let signal = TempDir::new().unwrap();
    let marker = signal.path().join("request");
    let mut script = manage_then_observe(3);
    script.extend([
        ("GET /api/aliases/3", 200, ALIAS.into()),
        (
            "POST /api/aliases/3/toggle",
            0,
            marker.display().to_string(),
        ),
    ]);
    let (url, h) = server(script);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    let args = ["apply", "review.plan", "--yes"];
    let mut child = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(&dir)
        .env("SIMPLELOGIN_API_KEY", SECRET)
        .env("ADDYIO_API_KEY", "mock-bearer")
        .env("CLOUDFLARE_API_TOKEN", "mock-bearer")
        .env("STALWART_API_TOKEN", "mock-bearer")
        .env("FASTMAIL_API_TOKEN", "mock-bearer")
        .env("GOOGLE_WORKSPACE_ACCESS_TOKEN", "mock-bearer")
        .env("GMAIL_ACCESS_TOKEN", "mock-bearer")
        .env("MICROSOFT365_ACCESS_TOKEN", "mock-bearer")
        .env("PROTON_SCIM_TOKEN", "mock-bearer")
        .args(args)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !marker.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10))
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(marker.exists());
    let state = dir.path().join(".mailops/mailops.toml.json");
    for path in [&state, &dir.path().join("review.plan")] {
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(
        std::fs::read_to_string(state)
            .unwrap()
            .contains("uncertain")
    );
    assert_eq!(run(&dir, &args).status.code(), Some(1));
    h.join().unwrap();
}
#[test]
fn dns_diff_flags_unexpected_mx_without_touching_real_dns() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let dig = dir.path().join("dig");
    std::fs::write(&dig,"#!/bin/sh\necho ';; status: NOERROR,'\necho 'mail.example.org. 60 IN MX 20 old.example.net.'\n").unwrap();
    std::fs::set_permissions(&dig, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        dir.path().join("dns.json"),
        r#"[{"name":"mail.example.org","type":"MX","value":"10 mx.example.net."}]"#,
    )
    .unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(&dir)
        .env("PATH", dir.path())
        .args([
            "dns",
            "diff",
            "mail.example.org",
            "--file",
            "dns.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(4), "{o:?}");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["unexpected_mx"][0]["value"], "20 old.example.net.");
    assert_eq!(v["missing"][0]["value"], "10 mx.example.net.");
}

#[test]
fn description_edit_sends_only_note_and_converges() {
    // Follow docs/quickstart.md from a fresh directory through a second clean plan.
    let mut replies = bulk_one(ALIAS, false);
    replies.extend(snapshot(ALIAS));
    replies.extend(manage_then_observe(3));
    replies.push(("PATCH /api/aliases/3", 200, "{}".into()));
    let updated = ALIAS.replace("General", "New");
    replies.extend(snapshot(&updated));
    replies.extend(bulk_one(&updated, true));
    replies.extend(snapshot(&updated));
    let (url, h) = server(replies);
    let dir = TempDir::new().unwrap();
    let check = |args: &[&str]| {
        let out = run(&dir, args);
        assert!(out.status.success(), "{args:?} {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    check(&[
        "import",
        "--provider",
        "simplelogin",
        "--alias",
        KEY,
        "--base-url",
        &url,
    ]);
    check(&["validate"]);
    let initial = check(&["plan"]);
    assert!(initial.contains("0 changes, 0 deletions, 0 managed") && !initial.contains('!'));
    check(&["manage", KEY]);
    let path = dir.path().join("mailops.toml");
    let original = std::fs::read(&path).unwrap();
    check(&["aliases", "describe", KEY, "New inquiries", "--dry-run"]);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    check(&["aliases", "describe", KEY, "New inquiries"]);
    check(&["validate"]);
    let plan = check(&["plan", "--out", "note.plan"]);
    assert!(plan.contains(r#"description  "General inquiries" -> "New inquiries""#));
    assert!(plan.contains("1 change, 0 deletions, 1 managed") && !plan.contains('!'));
    let unapproved = run(&dir, &["apply", "note.plan"]);
    assert_eq!(unapproved.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unapproved.stderr).contains("--yes"));
    let approved = run(&dir, &["apply", "note.plan", "--yes"]);
    assert!(approved.status.success(), "{approved:?}");
    for command in ["drift", "plan"] {
        let result = check(&[command]);
        assert!(result.contains("0 changes, 0 deletions, 1 managed") && !result.contains('!'));
    }
    let requests = h.join().unwrap();
    let writes: Vec<_> = requests.iter().filter(|s| !s.starts_with("GET ")).collect();
    assert_eq!(writes.len(), 1);
    assert_eq!(
        writes[0].split_once("\r\n\r\n").unwrap().1,
        r#"{"note":"New inquiries"}"#
    );
}

#[test]
fn changing_page_order_with_duplicate_alias_aborts_plan() {
    let mut pages = snapshot(ALIAS);
    pages[3].2 = pages[2].2.clone();
    let (url, h) = server(pages);
    let dir = fixture(&url);
    let o = run(&dir, &["plan", "--out", "invalid.plan"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!dir.path().join("invalid.plan").exists());
    h.join().unwrap();
}

#[test]
fn domain_inventory_accepts_documented_array_and_empty_envelope() {
    for (body, expected) in [(DOMAINS, 1), (r#"{"custom_domains":[]}"#, 0)] {
        let mut replies = snapshot(ALIAS);
        replies[1].2 = body.into();
        let (url, h) = server(replies);
        let o = run(&fixture(&url), &["domains", "list", "--json"]);
        assert!(o.status.success(), "{o:?}");
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["simplelogin"].as_object().unwrap().len(), expected);
        h.join().unwrap();
    }
}

#[test]
fn malformed_domain_inventory_identifies_endpoint_and_redacts_values() {
    for body in [
        r#"{"custom_domains":"mock-secret"}"#,
        r#"{"wrong":[]}"#,
        "<html>private@example.org</html>",
    ] {
        let (url, h) = server(vec![
            ("GET /api/v2/mailboxes", 200, BOXES.into()),
            ("GET /api/custom_domains", 200, body.into()),
        ]);
        let dir = TempDir::new().unwrap();
        let o = run(
            &dir,
            &[
                "import",
                "--provider",
                "simplelogin",
                "--base-url",
                &url,
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&o.stdout).contains("GET /api/custom_domains (HTTP 200)"));
        assert!(!dir.path().join("mailops.toml").exists());
        h.join().unwrap();
    }
}

#[test]
fn bulk_plan_for_497_aliases_and_paginated_listing_resumes_one_page() {
    let mut rows = String::new();
    let mut aliases = vec![];
    for i in 0..497 {
        rows.push_str(&format!(
            "alias{i}@mail.example.org,General inquiries,True,personal@example.com\r\n"
        ));
        let mut a: serde_json::Value = serde_json::from_str(ALIAS).unwrap();
        a["id"] = serde_json::json!(i + 1);
        a["email"] = serde_json::json!(format!("alias{i}@mail.example.org"));
        aliases.push(a);
    }
    let mut script = bulk(&rows);
    script.extend(bulk(&rows));
    script.extend(bulk(&rows));
    script.extend(snapshot(ALIAS).into_iter().take(2));
    // A second request for any earlier page would fail the scripted sequence.
    for (index, group) in aliases.chunks(20).enumerate() {
        if index == 24 {
            script.push(("GET /api/v2/aliases?page_id=24 ", 429, SECRET.into()))
        }
        script.push((
            "GET /api/v2/aliases?page_id=",
            200,
            serde_json::json!({"aliases":group}).to_string(),
        ));
    }
    script.push((
        "GET /api/v2/aliases?page_id=25 ",
        200,
        r#"{"aliases":[]}"#.into(),
    ));
    let (url, h) = server(script);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &[
            "import",
            "--provider",
            "simplelogin",
            "--base-url",
            &url,
            "--json",
        ],
    );
    let result: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(result["imported_aliases"], 497, "{o:?}");
    assert!(run(&dir, &["drift"]).status.success());
    let o = run(&dir, &["plan", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let result: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(result["drift"], false);
    let o = run(&dir, &["aliases", "list", "--json"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("429"));
    let requests = h.join().unwrap();
    assert_eq!(requests.len(), 38);
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("GET /api/v2/aliases?page_id=24 "))
            .count(),
        2
    );
}

#[test]
fn csv_notes_destinations_and_disabled_status_round_trip() {
    let mut script = bulk(
        "hello@mail.example.org,\"A, \"\"quote\"\"\nand line\",False,personal@example.com backup@example.net\r\n",
    );
    script[0].2 = BOXES.replace(
        "}]",
        r#"},{"id":2,"email":"backup@example.net","verified":true}]"#,
    );
    let (url, h) = server(script);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", "simplelogin", "--base-url", &url],
    );
    assert!(o.status.success(), "{o:?}");
    let raw = std::fs::read_to_string(dir.path().join("mailops.toml")).unwrap();
    let config = mailops_core::Config::parse(&raw).unwrap();
    let r = &config.domains["mail.example.org"].aliases["hello"];
    assert_eq!(r.description.as_deref(), Some("A, \"quote\"\nand line"));
    assert!(!r.enabled);
    assert_eq!(r.mailboxes, ["box_2", "box_1"]);
    h.join().unwrap();
}

#[test]
fn invalid_export_never_overwrites_or_leaks() {
    for rows in [
        "hello@mail.example.org,mock-secret,unknown,personal@example.com\n",
        "hello@mail.example.org,,True,private@example.org\n",
        "x@example.org,,True,personal@example.com\nx@example.org,,False,personal@example.com\n",
    ] {
        let (url, h) = server(bulk(rows));
        let dir = TempDir::new().unwrap();
        let o = run(
            &dir,
            &["import", "--provider", "simplelogin", "--base-url", &url],
        );
        assert_eq!(o.status.code(), Some(3));
        assert!(!dir.path().join("mailops.toml").exists());
        h.join().unwrap();
    }
}

#[test]
fn drift_cross_checks_managed_alias_with_direct_get() {
    let mut rows =
        "hello@mail.example.org,General inquiries,True,personal@example.com\n".to_string();
    for i in 0..20 {
        rows.push_str(&format!(
            "u{i}@mail.example.org,,True,personal@example.com\n"
        ))
    }
    let mut script = lookup_alias();
    script.extend(bulk(&rows));
    script.push((
        "GET /api/aliases/3 ",
        200,
        ALIAS.replace("General", "Changed"),
    ));
    let (url, h) = server(script);
    let dir = fixture(&url);
    assert!(run(&dir, &["manage", KEY]).status.success());
    let o = run(&dir, &["drift", "--json"]);
    assert_eq!(o.status.code(), Some(4), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("Changed inquiries"));
    h.join().unwrap();
}

#[test]
fn read_retries_are_bounded() {
    let mut script = snapshot(ALIAS);
    script[2] = ("GET /api/v2/aliases?page_id=0", 429, SECRET.into());
    script[3] = script[2].clone();
    let (url, h) = server(script);
    let o = run(&fixture(&url), &["plan"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("retry after 1 seconds"));
    assert_eq!(h.join().unwrap().len(), 4);
}

#[test]
fn rate_limited_toggle_is_read_back_but_never_replayed() {
    let mut script = manage_then_observe(3);
    script.extend([
        ("GET /api/aliases/3 ", 200, ALIAS.into()),
        ("POST /api/aliases/3/toggle", 429, SECRET.into()),
        ("GET /api/aliases/3 ", 200, ALIAS.into()),
    ]);
    let (url, h) = server(script);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    let o = run(&dir, &["apply", "review.plan", "--yes"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("429"));
    assert_eq!(
        h.join()
            .unwrap()
            .iter()
            .filter(|r| r.starts_with("POST"))
            .count(),
        1
    );
}

#[test]
fn missing_export_endpoint_falls_back_to_paginated_inventory() {
    let mut script = snapshot(ALIAS);
    script.insert(2, ("GET /api/export/aliases", 404, SECRET.into()));
    let (url, h) = server(script);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", "simplelogin", "--base-url", &url],
    );
    assert!(o.status.success(), "{o:?}");
    assert!(
        std::fs::read_to_string(dir.path().join("mailops.toml"))
            .unwrap()
            .contains("General inquiries")
    );
    h.join().unwrap();
}

#[test]
fn identical_address_with_replaced_id_is_still_drift() {
    let mut rows =
        "hello@mail.example.org,General inquiries,True,personal@example.com\n".to_string();
    for i in 0..20 {
        rows.push_str(&format!(
            "u{i}@mail.example.org,,True,personal@example.com\n"
        ))
    }
    let mut script = lookup_alias();
    script.extend(bulk(&rows));
    script.push(("GET /api/aliases/3 ", 400, SECRET.into()));
    script.extend(
        snapshot(&ALIAS.replace("\"id\":3", "\"id\":4"))
            .into_iter()
            .skip(2),
    );
    let (url, h) = server(script);
    let dir = fixture(&url);
    assert!(run(&dir, &["manage", KEY]).status.success());
    let o = run(&dir, &["drift", "--json"]);
    assert_eq!(o.status.code(), Some(4), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("ID changed"));
    h.join().unwrap();
}

#[test]
fn least_recent_ranks_497_declared_aliases_without_collecting_contacts() {
    let mut rows = Vec::new();
    let mut declarations = String::new();
    for i in 0..497 {
        let local = format!("alias{i:03}");
        declarations.push_str(&format!("\n[domains.\"mail.example.org\".aliases.{local}]\nenabled = true\nmailboxes = [\"personal\"]\n"));
        let event = if i % 2 == 0 {
            serde_json::Value::Null
        } else {
            serde_json::json!({"timestamp":2000-i,"contact":{"email":"private@example.org"}})
        };
        rows.push(serde_json::json!({"id":i+1,"email":format!("{local}@mail.example.org"),"enabled":i!=496,"creation_timestamp":1000-i,"latest_activity":event,"note":SECRET}));
    }
    // A catch-all alias outside TOML is older than every declared alias.
    rows.push(serde_json::json!({"id":498,"email":"dynamic@mail.example.org","enabled":true,"creation_timestamp":1,"latest_activity":null}));
    let mut replies: Vec<Reply> = rows
        .chunks(20)
        .map(|page| {
            (
                "GET /api/v2/aliases?page_id=",
                200,
                serde_json::json!({"aliases":page}).to_string(),
            )
        })
        .collect();
    replies.push((
        "GET /api/v2/aliases?page_id=25 ",
        200,
        r#"{"aliases":[]}"#.into(),
    ));
    let (url, h) = server(replies);
    let dir = fixture(&url);
    let path = dir.path().join("mailops.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let raw = format!(
        "{}{declarations}",
        config
            .split(".aliases.hello]")
            .next()
            .unwrap()
            .rsplit_once('[')
            .unwrap()
            .0
    );
    std::fs::write(&path, &raw).unwrap();
    let out = run(
        &dir,
        &[
            "aliases",
            "list",
            "--least-recent",
            "--limit",
            "2",
            "--json",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["checked"], 497);
    assert_eq!(result["with_retained_activity"], 248);
    assert_eq!(result["without_retained_activity"], 249);
    assert_eq!(result["activity_scope"], "retained_events_only");
    assert_eq!(
        result["no_recorded_activity"][0]["last_activity"],
        serde_json::Value::Null
    );
    assert_eq!(
        result["least_recent"][0]["address"],
        "alias495@mail.example.org"
    );
    assert_eq!(result["least_recent"][1]["last_activity"], 1507);
    assert_eq!(
        result["no_recorded_activity"][0]["address"],
        "alias496@mail.example.org"
    );
    assert_eq!(result["no_recorded_activity"][0]["enabled"], false);
    assert_eq!(result["no_recorded_activity"].as_array().unwrap().len(), 2);
    assert_eq!(result["least_recent"].as_array().unwrap().len(), 2);
    assert_eq!(std::fs::read_to_string(path).unwrap(), raw);
    assert!(!dir.path().join(".mailops").exists());
    assert_eq!(h.join().unwrap().len(), 26);
}

#[test]
fn least_recent_displays_utc_and_distinguishes_null_from_missing() {
    for event in [Some("null"), Some(r#"{"timestamp":86400}"#), None] {
        let mut a = serde_json::json!({"id":3,"email":KEY,"enabled":false,"creation_timestamp":1});
        if let Some(value) = event {
            a["latest_activity"] = serde_json::from_str(value).unwrap()
        }
        let replies = snapshot(&a.to_string())
            .into_iter()
            .skip(2)
            .take(if event.is_some() { 2 } else { 1 })
            .collect();
        let (url, h) = server(replies);
        let out = run(&fixture(&url), &["aliases", "list", "--least-recent"]);
        if let Some(value) = event {
            assert!(out.status.success(), "{out:?}");
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(text.contains("disabled"));
            assert!(text.contains("14 days"));
            assert_eq!(text.contains("last use unknown"), value == "null");
            assert!(text.contains(if value == "null" {
                "created Thu, 01 Jan 1970 00:00:01 GMT"
            } else {
                "last activity Fri, 02 Jan 1970 00:00:00 GMT"
            }));
        } else {
            assert_eq!(out.status.code(), Some(3));
        }
        h.join().unwrap();
    }
}

#[test]
fn least_recent_refuses_partial_results_and_duplicate_pages() {
    let row = serde_json::json!({"id":3,"email":KEY,"enabled":true,"creation_timestamp":10,"latest_activity":null});
    for duplicate in [false, true] {
        let mut pages = snapshot(&row.to_string());
        if duplicate {
            pages[3].2 = pages[2].2.clone()
        } else {
            pages[2].2 = pages[2].2.replace(KEY, "other@mail.example.org")
        }
        let (url, h) = server(pages.into_iter().skip(2).collect());
        let out = run(
            &fixture(&url),
            &["aliases", "list", "--least-recent", "--json"],
        );
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(KEY));
        h.join().unwrap();
    }
}

fn large_account() -> String {
    let mut rows =
        "hello@mail.example.org,General inquiries,True,personal@example.com\r\n".to_string();
    for n in 0..496 {
        rows.push_str(&format!(
            "alias{n}@mail.example.org,,True,personal@example.com\r\n"
        ));
    }
    rows
}

fn reviewed_inventory(rows: &str, target: &str) -> Vec<Reply> {
    let mut reads = bulk(rows);
    reads.push(("GET /api/aliases/3 ", 200, target.into()));
    reads
}

fn import_and_edit(url: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    let result = run(
        &dir,
        &["import", "--provider", "simplelogin", "--base-url", url],
    );
    assert!(result.status.success(), "{result:?}");
    assert!(run(&dir, &["manage", KEY]).status.success());
    let path = dir.path().join("mailops.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(path, text.replace("General inquiries", "Updated inquiries")).unwrap();
    let o = run(&dir, &["plan", "--out", "large.plan", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let p: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(p["changes"], 1);
    assert_eq!(p["actions"][0]["before"]["id"], "3");
    assert_eq!(p["conflicts"], serde_json::json!([]));
    dir
}

#[test]
fn single_note_edit_on_497_aliases_uses_one_search_and_no_full_scans() {
    let rows = large_account();
    let mut script = bulk(&rows);
    let other = ALIAS
        .replace(KEY, "another@mail.example.org")
        .replace("\"id\":3", "\"id\":20")
        .replace("General inquiries", KEY);
    script.push(snapshot(&format!("{other},{ALIAS}"))[2].clone());
    for _ in 0..3 {
        script.extend(reviewed_inventory(&rows, ALIAS))
    }
    script.push(("PATCH /api/aliases/3 ", 200, "{}".into()));
    let updated = reviewed_inventory(
        &rows.replace("General", "Updated"),
        &ALIAS.replace("General", "Updated"),
    );
    script.extend(updated.clone());
    script.extend(updated);
    let (url, h) = server(script);
    let dir = import_and_edit(&url);
    let o = run(&dir, &["apply", "large.plan", "--yes"]);
    assert!(o.status.success(), "{o:?}");
    let o = run(&dir, &["plan", "--json"]);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["changes"],
        0
    );
    let requests = h.join().unwrap();
    assert_eq!(requests.len(), 25);
    let searches: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("GET /api/v2/aliases?"))
        .collect();
    assert_eq!(searches.len(), 1);
    assert!(searches[0].contains(r#"{"query":"hello@mail.example.org"}"#));
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
        1
    );
}

#[test]
fn bulk_review_rejects_unmanaged_change_or_replaced_managed_id() {
    for replaced in [false, true] {
        let rows = large_account();
        let mut script = bulk(&rows);
        script.extend(lookup_alias());
        script.extend(reviewed_inventory(&rows, ALIAS));
        if replaced {
            script.extend(bulk(&rows));
            script.push(("GET /api/aliases/3 ", 400, SECRET.into()));
            script.extend(
                snapshot(&ALIAS.replace("\"id\":3", "\"id\":7"))
                    .into_iter()
                    .skip(2),
            );
        } else {
            script.extend(reviewed_inventory(
                &rows.replace(
                    "alias99@mail.example.org,,True",
                    "alias99@mail.example.org,,False",
                ),
                ALIAS,
            ));
        }
        let (url, h) = server(script);
        let dir = import_and_edit(&url);
        let o = run(&dir, &["apply", "large.plan", "--yes"]);
        assert_eq!(o.status.code(), Some(2), "{o:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("stale plan"));
        assert!(h.join().unwrap().iter().all(|r| r.starts_with("GET ")));
    }
}

#[test]
fn saved_full_inventory_still_verifies_every_id() {
    let mut rows = String::new();
    let mut aliases = vec![];
    for i in 0..21 {
        rows.push_str(&format!(
            "alias{i}@mail.example.org,General inquiries,True,personal@example.com\r\n"
        ));
        let mut a: serde_json::Value = serde_json::from_str(ALIAS).unwrap();
        a["id"] = serde_json::json!(i + 1);
        a["email"] = serde_json::json!(format!("alias{i}@mail.example.org"));
        aliases.push(a);
    }
    let mut script = bulk(&rows);
    for pass in 0..3 {
        script.extend(snapshot(ALIAS).into_iter().take(2));
        if pass == 0 {
            script.push(("GET /api/export/aliases", 404, String::new()));
        }
        if pass == 2 {
            aliases[20]["id"] = serde_json::json!(120);
        }
        for group in aliases.chunks(20) {
            script.push((
                "GET /api/v2/aliases?page_id=",
                200,
                serde_json::json!({"aliases":group}).to_string(),
            ));
        }
        script.push((
            "GET /api/v2/aliases?page_id=2 ",
            200,
            r#"{"aliases":[]}"#.into(),
        ));
    }
    let (url, h) = server(script);
    let dir = TempDir::new().unwrap();
    assert!(
        run(
            &dir,
            &["import", "--provider", "simplelogin", "--base-url", &url]
        )
        .status
        .success()
    );
    assert!(run(&dir, &["plan", "--out", "full.plan"]).status.success());
    let args = ["apply", "full.plan", "--yes"];
    assert!(run(&dir, &args).status.success());
    let stale = run(&dir, &args);
    assert_eq!(stale.status.code(), Some(2), "{stale:?}");
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale plan"));
    h.join().unwrap();
}

fn local_state(dir: &TempDir) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.path().join(".mailops/mailops.toml.json")).unwrap())
        .unwrap()
}

fn release_offline(dir: &TempDir, resource: &str) -> serde_json::Value {
    let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(dir)
        .env_remove("SIMPLELOGIN_API_KEY")
        .args(["unmanage", resource, "--json"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn manage_unmanage_are_idempotent_and_domain_ownership_is_independent() {
    let mut script = lookup_alias();
    script.extend(lookup_alias());
    script.push(snapshot(ALIAS)[1].clone());
    let (url, h) = server(script);
    let dir = fixture(&url);
    let config = dir.path().join("mailops.toml");
    let before = std::fs::read(&config).unwrap();
    for changed in [true, false] {
        let o = run(&dir, &["manage", KEY, "--json"]);
        assert!(o.status.success(), "{o:?}");
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v, serde_json::json!({"managed":KEY,"changed":changed}));
        assert_eq!(local_state(&dir)["ownership_revision"], 1);
    }
    let domain = "mail.example.org";
    assert!(run(&dir, &["manage", domain]).status.success());
    assert!(h.join().unwrap().iter().all(|s| s.starts_with("GET ")));
    let state = local_state(&dir);
    assert_eq!(state["managed"][domain]["id"], "4");
    assert_eq!(state["managed"][KEY]["id"], "3");
    for changed in [true, false] {
        assert_eq!(
            release_offline(&dir, domain),
            serde_json::json!({"unmanaged":domain,"changed":changed})
        );
        let state = local_state(&dir);
        assert_eq!(state["ownership_revision"], 3);
        assert_eq!(state["managed"][KEY]["id"], "3");
        assert!(state["managed"].get(domain).is_none());
    }
    assert_eq!(release_offline(&dir, KEY)["changed"], true);
    assert_eq!(local_state(&dir)["managed"], serde_json::json!({}));
    assert_eq!(std::fs::read(config).unwrap(), before);
}

#[test]
fn old_state_and_adopt_remain_usable_and_release_preserves_history() {
    let (url, h) = server(lookup_alias());
    let dir = fixture(&url);
    assert!(run(&dir, &["adopt", KEY]).status.success());
    h.join().unwrap();
    let mut old = local_state(&dir);
    old.as_object_mut().unwrap().remove("ownership_revision");
    let target = serde_json::json!({"id":"3","enabled":true,"description":"old","mailboxes":["personal@example.com"]});
    old["journal"] = serde_json::json!([{"status":"completed","action":{"account":"simplelogin","resource":KEY,"operation":"update","before":target,"after":target}}]);
    std::fs::write(
        dir.path().join(".mailops/mailops.toml.json"),
        serde_json::to_vec(&old).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("mailops.toml"),
        EXAMPLE.split("[domains.").next().unwrap(),
    )
    .unwrap();
    assert_eq!(release_offline(&dir, KEY)["changed"], true);
    let state = local_state(&dir);
    assert_eq!(state["managed"], serde_json::json!({}));
    assert_eq!(state["journal"], old["journal"]);
    assert_eq!(state["ownership_revision"], 1);
}

#[test]
fn releasing_and_rebinding_same_id_invalidates_reviewed_plan() {
    let mut script = manage_then_observe(1);
    script.extend(lookup_alias());
    let (url, h) = server(script);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    assert_eq!(release_offline(&dir, KEY)["changed"], true);
    assert!(run(&dir, &["manage", KEY]).status.success());
    h.join().unwrap();
    let o = run(&dir, &["apply", "review.plan", "--yes"]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("ownership changed"));
}

#[test]
fn manage_cannot_replace_an_existing_id() {
    let mut script = lookup_alias();
    script.push(snapshot(&ALIAS.replace("\"id\":3", "\"id\":4"))[2].clone());
    let (url, h) = server(script);
    let dir = fixture(&url);
    assert!(run(&dir, &["manage", KEY]).status.success());
    let before = local_state(&dir);
    assert_eq!(run(&dir, &["manage", KEY]).status.code(), Some(1));
    assert_eq!(local_state(&dir), before);
    h.join().unwrap();
}

#[test]
fn released_alias_with_drift_requires_explicit_management() {
    let mut script = lookup_alias();
    script.extend(snapshot(&ALIAS.replace("General", "Changed")));
    let (url, h) = server(script);
    let dir = fixture(&url);
    assert!(run(&dir, &["manage", KEY]).status.success());
    release_offline(&dir, KEY);
    let o = run(&dir, &["plan", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let p: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(p["actions"], serde_json::json!([]));
    assert_eq!(p["managed"], 0);
    assert!(
        p["conflicts"][0]
            .as_str()
            .unwrap()
            .contains("mailops manage")
    );
    h.join().unwrap();
}

#[tokio::test]
async fn bearer_errors_redact_response_and_reject_insecure_origins() {
    use mailops_provider::http::Http;
    for url in [
        "http://example.org",
        "https://user:pass@example.org",
        "https://example.org/?secret",
    ] {
        assert!(Http::new(url.into(), "mock-bearer").is_err());
    }
    for status in [302, 401, 429] {
        let (url, h) = bearer(vec![("GET /test", status, "mock-bearer".into())]);
        let error = Http::new(url, "mock-bearer")
            .unwrap()
            .read::<serde_json::Value>("/test", None)
            .await
            .unwrap_err();
        assert_eq!(error, format!("provider HTTP error {status}"));
        h.join().unwrap();
    }
}

#[path = "providers/addyio.rs"]
mod addyio;

#[test]
fn audit_uses_export_and_keeps_state_untouched() {
    let mut script = bulk("other@mail.example.org,,false,personal@example.com\r\n");
    script.extend(script.clone());
    let (url, h) = server(script);
    let dir = fixture(&url);
    let o = run(&dir, &["audit", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let r = &v["accounts"]["simplelogin"];
    assert_eq!(r["counts"]["disabled_aliases"], 1);
    assert_eq!(r["counts"]["missing_descriptions"], 1);
    assert_eq!(r["findings"]["missing_declared_aliases"][0], KEY);
    assert_eq!(r["activity"], "not_requested");
    let summary = run(&dir, &["audit"]);
    assert!(summary.status.success());
    assert!(!String::from_utf8_lossy(&summary.stdout).contains('@'));
    assert!(!dir.path().join(".mailops").exists());
    h.join().unwrap();
}

#[test]
fn credentials_are_pinned_to_the_operator_configured_endpoint() {
    let (url, h) = server(snapshot(ALIAS));
    let dir = fixture(&url);
    let echo = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|p| p.join("echo"))
        .find(|p| p.is_absolute() && p.is_file())
        .expect("echo on test PATH");
    let invoke = |endpoint: &str, args: &[&str]| {
        let helper = serde_json::json!({"SIMPLELOGIN_API_KEY":{"provider":"simplelogin","base_url":endpoint,"argv":[echo,SECRET]}});
        let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
            .current_dir(dir.path())
            .env_remove("SIMPLELOGIN_API_KEY")
            .env("MAILOPS_AUTH_HELPERS", helper.to_string())
            .args(args)
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&o.stdout).contains(SECRET)
                && !String::from_utf8_lossy(&o.stderr).contains(SECRET)
        );
        o.status.code()
    };
    assert_eq!(invoke("wrong", &["validate"]), Some(0));
    assert_eq!(invoke("wrong", &["aliases", "list"]), Some(3));
    assert_eq!(invoke(&url, &["aliases", "list"]), Some(0));
    h.join().unwrap();
}

#[path = "providers/inspection.rs"]
mod inspection;

#[test]
fn audit_missing_activity_is_not_evidence_of_inactivity() {
    let mut replies = bulk_one(ALIAS, false);
    let rows = r#"{"id":3,"email":"hello@mail.example.org","enabled":true,"creation_timestamp":1600000000,"latest_activity":null}"#;
    replies.extend(snapshot(rows).into_iter().skip(2));
    let (url, h) = server(replies);
    let dir = fixture(&url);
    let o = run(&dir, &["audit", "--activity-days", "7", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let f = &v["accounts"]["simplelogin"]["findings"];
    assert_eq!(f["no_retained_activity"][0], KEY);
    assert!(f.get("last_retained_activity_before_cutoff").is_none());
    h.join().unwrap();
}
#[test]
fn identity_assertions_are_provider_specific_and_unique() {
    let dir = TempDir::new().unwrap();
    let record =
        "[[identities.work]]\nkind='directory_user'\naddress='person@example.org'\nactive=true\n";
    for (kind, rows, valid) in [
        ("gmail", 1, false),
        ("google-workspace", 1, true),
        ("google-workspace", 2, false),
    ] {
        std::fs::write(
            dir.path().join("mailops.toml"),
            format!(
                "version=1\n[providers.work]\ntype='{kind}'\napi_key_env='UNSET'\n{}",
                record.repeat(rows)
            ),
        )
        .unwrap();
        assert_eq!(run(&dir, &["validate"]).status.success(), valid);
    }
}

#[test]
fn doctor_before_import_is_read_only() {
    let dir = TempDir::new().unwrap();
    let (url, h) = server(bulk_one(ALIAS, false));
    let o = run(
        &dir,
        &[
            "doctor",
            "--provider",
            "simplelogin",
            "--base-url",
            &url,
            "--json",
        ],
    );
    assert!(o.status.success(), "{o:?}");
    assert!(!String::from_utf8_lossy(&o.stdout).contains('@'));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    h.join().unwrap();
}

#[test]
fn doctor_reports_every_account_without_exporting_inventory() {
    let (url, h) = server(bulk_one(ALIAS, false));
    let dir = fixture(&url);
    let path = dir.path().join("mailops.toml");
    let mut config = std::fs::read_to_string(&path).unwrap();
    config.push_str(
        "\n[providers.absent]\ntype='simplelogin'\napi_key_env='MAILOPS_TEST_UNSET_90428'\n",
    );
    std::fs::write(path, config).unwrap();
    assert!(run(&dir, &["doctor", "--offline"]).status.success());
    let o = run(&dir, &["doctor", "--json"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&o.stdout).contains('@'));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["accounts"]["simplelogin"]["status"], "inventory readable");
    assert_eq!(v["ok"], false);
    assert!(!dir.path().join(".mailops").exists());
    h.join().unwrap();
}
#[test]
fn doctor_redacts_failed_probes() {
    let (url, h) = server(vec![("GET /api/v2/mailboxes", 403, SECRET.into())]);
    let dir = fixture(&url);
    assert_eq!(run(&dir, &["doctor"]).status.code(), Some(3));
    h.join().unwrap();
}

#[test]
fn offline_demo_converges_then_detects_external_change() {
    let dir = TempDir::new().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(dir.path())
        .env_clear()
        .args(["demo", "--json"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["completed"], 1);
    assert_eq!(v["converged"], true);
    assert_eq!(v["external_drift"][0]["operation"], "toggle");
    assert_eq!(v["external_drift"][0]["after"]["enabled"], true);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn state_backup_restores_offline_and_preserves_uncertainty() {
    use std::os::unix::fs::PermissionsExt;
    let dir = fixture("http://127.0.0.1:1");
    let root = dir.path().join(".mailops");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state = root.join("mailops.toml.json");
    let alias = serde_json::json!({"id":"3","enabled":true,"description":"test","mailboxes":["personal@example.com"]});
    let original = serde_json::json!({"managed":{(KEY):{"account":"simplelogin","id":"3","settings":{"type":"simplelogin","api_key_env":"SIMPLELOGIN_API_KEY","base_url":"http://127.0.0.1:1"}}},"ownership_revision":42,"journal":[{"status":"uncertain","action":{"account":"simplelogin","resource":KEY,"operation":"toggle","before":alias,"after":alias}}]});
    std::fs::write(&state, original.to_string()).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
    let backup = ["state", "backup", "safe.mailops-backup"];
    let restore = ["state", "restore", "safe.mailops-backup", "--yes"];
    assert!(run(&dir, &backup).status.success());
    assert!(!run(&dir, &backup).status.success());
    let file = dir.path().join(backup[2]);
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!std::fs::read_to_string(&file).unwrap().contains(SECRET));
    assert!(!run(&dir, &restore).status.success());
    std::fs::remove_file(&state).unwrap();
    assert!(!run(&dir, &restore[..3]).status.success());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!run(&dir, &restore).status.success());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(run(&dir, &restore).status.success());
    let recovered: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state).unwrap()).unwrap();
    assert_eq!(recovered["managed"], original["managed"]);
    assert_eq!(recovered["journal"], original["journal"]);
    assert_ne!(recovered["ownership_revision"], 42);
}

#[test]
fn completions_are_offline_and_cover_all_shells() {
    let dir = TempDir::new().unwrap();
    for shell in ["bash", "zsh", "fish", "powershell", "nushell", "nu"] {
        let o = run(&dir, &["completions", shell]);
        assert!(o.status.success(), "{shell} {o:?}");
        let script = String::from_utf8(o.stdout).unwrap();
        assert!(
            script.contains("mailops") && script.contains("doctor") && script.contains("restore"),
            "{shell}"
        );
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn vanished_import_never_proposes_implicit_recreation() {
    let mut script = bulk_one(ALIAS, false);
    let mut empty = snapshot("");
    empty.pop();
    script.extend(empty);
    let (url, h) = server(script);
    let dir = TempDir::new().unwrap();
    assert!(
        run(
            &dir,
            &["import", "--provider", "simplelogin", "--base-url", &url]
        )
        .status
        .success()
    );
    let o = run(&dir, &["plan", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let plan: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(plan["actions"], serde_json::json!([]));
    assert!(
        plan["conflicts"][0]
            .as_str()
            .unwrap()
            .contains("declared alias missing")
    );
    h.join().unwrap();
}

#[test]
fn split_preserves_root_state_saved_plan_and_formatting() {
    use std::os::unix::fs::PermissionsExt;
    let mut script = manage_then_observe(1);
    script.extend(snapshot(ALIAS));
    let (url, h) = server(script);
    let dir = fixture(&url);
    let root = dir.path().join("mailops.toml");
    let original = std::fs::read(&root).unwrap();
    assert!(run(&dir, &["manage", KEY]).status.success());
    assert!(
        run(&dir, &["plan", "--out", "review.plan"])
            .status
            .success()
    );
    let state = dir.path().join(".mailops/mailops.toml.json");
    let saved = std::fs::read(&state).unwrap();
    let folder = dir.path().join("mailops.d");
    assert!(run(&dir, &["config", "split"]).status.success());
    assert!(!folder.exists());
    assert_eq!(std::fs::read(&root).unwrap(), original);
    let split = run(&dir, &["config", "split", "--yes"]);
    assert!(split.status.success(), "{split:?}");
    assert_eq!(
        std::fs::read(dir.path().join(".mailops/mailops.toml.before-split.toml")).unwrap(),
        original
    );
    let part = folder.join("mail.example.org.toml");
    assert_eq!(part.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(
        folder.metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(run(&dir, &["fmt", "--check"]).status.success());
    let mut body = std::fs::read_to_string(&part).unwrap();
    body.push_str("\n# extra comment\n");
    std::fs::write(&part, body).unwrap();
    assert!(!run(&dir, &["fmt", "--check"]).status.success());
    assert!(run(&dir, &["fmt"]).status.success());
    assert!(run(&dir, &["fmt", "--check"]).status.success());
    assert!(!run(&dir, &["config", "split", "--yes"]).status.success());
    assert_eq!(saved, std::fs::read(state).unwrap());
    let applied = run(&dir, &["apply", "review.plan", "--yes"]);
    assert!(applied.status.success(), "{applied:?}");
    h.join().unwrap();
}

#[test]
fn include_paths_and_duplicates_fail_closed() {
    let dir = fixture("http://127.0.0.1:1");
    let root = dir.path().join("mailops.toml");
    let domain = dir.path().join("zone.toml");
    let write =
        |list: &str| std::fs::write(&root, format!("include = [{list}]\n{EXAMPLE}")).unwrap();
    std::fs::write(
        &domain,
        "[domains.'second.example.org']\nprovider='simplelogin'\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&domain, dir.path().join("link.toml")).unwrap();
    for list in [
        "'../zone.toml'",
        "'/zone.toml'",
        "'missing.toml'",
        "'zone.toml','zone.toml'",
        "'link.toml'",
        "'mailops.toml'",
        "'.mailops/private.toml'",
    ] {
        write(list);
        assert_eq!(run(&dir, &["validate"]).status.code(), Some(2), "{list}");
    }
    write("'zone.toml'");
    assert!(run(&dir, &["validate"]).status.success());
    for content in [
        "[domains.'mail.example.org']\nprovider='simplelogin'",
        "include=['zone.toml']",
        "[providers.test]\ntype='simplelogin'",
        "[domains.'second.example.org']\nprovider='missing'",
        "[domains.'second.example.org']\nprovider='simplelogin'\ninvalid=true",
    ] {
        std::fs::write(&domain, content).unwrap();
        assert_eq!(run(&dir, &["validate"]).status.code(), Some(2));
    }
}
#[test]
fn split_never_replaces_existing_files() {
    let dir = fixture("http://127.0.0.1:1");
    let root = dir.path().join("mailops.toml");
    let original = std::fs::read(&root).unwrap();
    let dest = dir.path().join("mailops.d");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("existing"), "keep").unwrap();
    assert!(!run(&dir, &["config", "split", "--yes"]).status.success());
    assert_eq!(std::fs::read(&root).unwrap(), original);
    assert_eq!(
        std::fs::read_to_string(dest.join("existing")).unwrap(),
        "keep"
    );
}

#[path = "ownership/bulk.rs"]
mod ownership;

#[path = "aliases/edit.rs"]
mod alias_edit;

#[path = "diagnostics/health.rs"]
mod health;
