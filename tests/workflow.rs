use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Output},
    thread,
};
use tempfile::TempDir;
const EXAMPLE: &str = include_str!("../examples/inspect.toml");
const BOXES: &str = r#"{"mailboxes":[{"id":1,"email":"personal@example.com","verified":true}]}"#;
const DOMAINS: &str = r#"[{"id":4,"domain_name":"mail.example.org","catch_all":false,"is_verified":true,"mailboxes":[{"id":1,"email":"personal@example.com"}]}]"#;
const ALIAS: &str = r#"{"id":3,"email":"hello@mail.example.org","enabled":true,"note":"General inquiries","mailboxes":[{"id":1,"email":"personal@example.com"}],"latest_activity":{"contact":{"email":"private@example.org"}}}"#;
const SECRET: &str = "mock-secret";
fn run(dir: &TempDir, args: &[&str]) -> Output {
    let o = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(dir)
        .env("SIMPLELOGIN_API_KEY", SECRET)
        .args(args)
        .output()
        .unwrap();
    for bytes in [&o.stdout, &o.stderr] {
        let s = String::from_utf8_lossy(bytes);
        assert!(!s.contains(SECRET) && !s.contains("private@example.org"));
    }
    o
}
type Reply = (&'static str, u16, String);
fn snapshot(alias: &str) -> Vec<Reply> {
    vec![
        ("GET /api/v2/mailboxes", 200, BOXES.into()),
        ("GET /api/custom_domains", 200, DOMAINS.into()),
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
fn server(replies: Vec<Reply>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let mut requests = vec![];
        for (path, status, data) in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0; 16384];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(request.starts_with(path), "{request}");
            assert!(
                request
                    .to_lowercase()
                    .contains("authentication: mock-secret")
            );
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
            write!(stream,"HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\nRetry-After: 42\r\n\r\n{data}",data.len()).unwrap();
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
    for (code, needle) in [(401, "authentication"), (429, "42 seconds"), (500, "500")] {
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
    let mut replies = snapshot(ALIAS);
    for _ in 0..4 {
        replies.extend(snapshot(ALIAS))
    }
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
        run(&dir, &["adopt", "hello@mail.example.org"])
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
    let o = run(dir, &["adopt", KEY]);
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
    let mut script = snapshot(ALIAS).repeat_with_more(3);
    script.extend([
        ("GET /api/aliases/3", 200, ALIAS.into()),
        ("POST /api/aliases/3/toggle", 502, SECRET.into()),
        ("GET /api/aliases/3", 200, off.clone()),
    ]);
    script.extend(snapshot(&off).repeat_with_more(3));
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
    let mut replies = snapshot(ALIAS).repeat_with_more(1);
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
    let mut script = snapshot(ALIAS).repeat_with_more(3);
    script.extend([
        ("GET /api/aliases/3", 200, ALIAS.into()),
        ("POST /api/aliases/3/toggle", 500, SECRET.into()),
        ("GET /api/aliases/3", 500, SECRET.into()),
    ]);
    script.extend(snapshot(ALIAS).repeat_with_more(2));
    let (url, h) = server(script);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    let apply = ["apply", "review.plan", "--yes"];
    assert_eq!(run(&dir, &apply).status.code(), Some(3));
    let path = dir.path().join(".mailops/mailops.toml.json");
    let state = std::fs::read_to_string(&path).unwrap();
    assert!(state.contains("uncertain") && !state.contains(SECRET));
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
    let before = snapshot(ALIAS);
    let changed = ALIAS
        .replace("General", "Updated")
        .replace("}]", r#"},{"id":2,"email":"backup@example.net"}]"#);
    let mut replies = before.repeat_with_more(3);
    replies.push(("PATCH /api/aliases/3", 200, "{}".into()));
    replies.extend(snapshot(&changed));
    for (path, _, body) in &mut replies {
        if path.ends_with("mailboxes") {
            body.clone_from(&boxes)
        }
    }
    let (url, h) = server(replies);
    let dir = fixture(&url);
    assert!(run(&dir, &["adopt", KEY]).status.success());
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
    replies.extend(snapshot(ALIAS).repeat_with_more(1));
    let (url, h) = server(replies);
    let dir = fixture(&url);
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
    let mut script = snapshot(ALIAS).repeat_with_more(3);
    script.extend([
        ("GET /api/aliases/3", 200, ALIAS.into()),
        (
            "POST /api/aliases/3/toggle",
            0,
            marker.display().to_string(),
        ),
    ]);
    script.extend(snapshot(ALIAS));
    let (url, h) = server(script);
    let dir = fixture(&url);
    prepare_toggle(&dir);
    let args = ["apply", "review.plan", "--yes"];
    let mut child = Command::new(env!("CARGO_BIN_EXE_mailops"))
        .current_dir(&dir)
        .env("SIMPLELOGIN_API_KEY", SECRET)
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
    let mut replies = snapshot(ALIAS).repeat_with_more(4);
    replies.push(("PATCH /api/aliases/3", 200, "{}".into()));
    replies.extend(snapshot(&ALIAS.replace("General", "New")).repeat_with_more(1));
    let (url, h) = server(replies);
    let dir = fixture(&url);
    assert!(run(&dir, &["adopt", KEY]).status.success());
    let path = dir.path().join("mailops.toml");
    std::fs::write(
        &path,
        std::fs::read_to_string(&path)
            .unwrap()
            .replace("General", "New"),
    )
    .unwrap();
    assert!(run(&dir, &["plan", "--out", "note.plan"]).status.success());
    let unapproved = run(&dir, &["apply", "note.plan"]);
    assert_eq!(unapproved.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unapproved.stderr).contains("--yes"));
    let approved = run(&dir, &["apply", "note.plan", "--yes"]);
    assert!(approved.status.success(), "{approved:?}");
    assert!(run(&dir, &["drift"]).status.success());
    let requests = h.join().unwrap();
    let writes: Vec<_> = requests.iter().filter(|s| !s.starts_with("GET ")).collect();
    assert_eq!(writes.len(), 1);
    assert_eq!(
        writes[0].split_once("\r\n\r\n").unwrap().1,
        r#"{"note":"New inquiries"}"#
    );
}

#[test]
fn changing_page_order_with_duplicate_alias_aborts_import() {
    let mut pages = snapshot(ALIAS);
    pages[3].2 = pages[2].2.clone();
    let (url, h) = server(pages);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", "simplelogin", "--base-url", &url],
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(!dir.path().join("mailops.toml").exists());
    h.join().unwrap();
}
