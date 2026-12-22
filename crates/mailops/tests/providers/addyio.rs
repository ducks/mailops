use super::*;
use serde_json::json;
fn inventory(enabled: bool, note: &str, route: usize) -> Vec<Reply> {
    let boxes = [
        json!({"id":"one","email":"personal@example.com","active":true,"email_verified_at":"today"}),
        json!({"id":"two","email":"work@example.com","active":true,"email_verified_at":"today"}),
    ];
    let mut replies=vec![
 ("GET /api/v1/recipients",200,json!({"data":boxes}).to_string()),
 ("GET /api/v1/domains",200,json!({"data":[{"id":"d","domain":"mail.example.org","active":true,"catch_all":true,"default_recipient":boxes[0],"domain_verified_at":"today","domain_mx_validated_at":"today"}]}).to_string())];
    for (page, path, entry) in [
        (
            1,
            "GET /api/v1/aliases?with=recipients&sort=email&page%5Bsize%5D=100&page%5Bnumber%5D=1",
            json!({"id":"a","email":KEY,"active":enabled,"description":note,"recipients":[boxes[route]],"from_name":"private@example.org"}),
        ),
        (
            2,
            "GET /api/v1/aliases?with=recipients&sort=email&page%5Bsize%5D=100&page%5Bnumber%5D=2",
            json!({"id":"b","email":"inherited@mail.example.org","active":true,"description":null,"recipients":[]}),
        ),
    ] {
        replies.push((
            path,
            200,
            json!({"data":[entry],"meta":{"current_page":page,"last_page":2,"total":2}})
                .to_string(),
        ))
    }
    replies
}
#[test]
fn reviewed_edit_uses_independent_writes_and_converges() {
    let old = inventory(true, "Old", 0);
    let mut replies = Vec::new();
    for _ in 0..6 {
        replies.extend(old.clone())
    }
    replies.push(("DELETE /api/v1/active-aliases/a", 204, String::new()));
    for _ in 0..2 {
        replies.extend(inventory(false, "Old", 0))
    }
    replies.push(("PATCH /api/v1/aliases/a", 200, "{}".into()));
    for _ in 0..2 {
        replies.extend(inventory(false, "New", 0))
    }
    replies.push(("POST /api/v1/alias-recipients", 200, "{}".into()));
    for _ in 0..2 {
        replies.extend(inventory(false, "New", 1))
    }
    let (url, h) = bearer(replies);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", "addyio", "--base-url", &url],
    );
    assert!(o.status.success(), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("cannot represent"));
    let file = dir.path().join("mailops.toml");
    let c = std::fs::read_to_string(&file).unwrap();
    assert!(
        !c.contains("private@example.org")
            && !c.contains("mock-bearer")
            && !c.contains("inherited@")
    );
    for args in [&["drift"][..], &["manage", KEY]] {
        assert!(run(&dir, args).status.success())
    }
    std::fs::write(
        file,
        c.replace("Old", "New")
            .replace("enabled = true", "enabled = false")
            .replace("[\"box_one\"]", "[\"box_two\"]"),
    )
    .unwrap();
    for args in [
        &["plan", "--out", "review.plan"][..],
        &["apply", "review.plan", "--yes"],
        &["drift"],
    ] {
        let o = run(&dir, args);
        assert!(o.status.success(), "{o:?}");
    }
    let requests = h.join().unwrap();
    let writes: Vec<_> = requests.iter().filter(|r| !r.starts_with("GET")).collect();
    assert_eq!(writes.len(), 3);
    assert!(writes[1].ends_with(r#"{"description":"New"}"#));
    assert!(writes[2].ends_with(r#"{"alias_id":"a","recipient_ids":["two"]}"#));
}
#[test]
fn missing_page_refuses_import() {
    let mut replies = inventory(true, "Old", 0);
    replies[3].2 = replies[2].2.clone();
    let (url, h) = bearer(replies);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", "addyio", "--base-url", &url],
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(!dir.path().join("mailops.toml").exists());
    h.join().unwrap();
}

#[test]
fn mixed_accounts_use_separate_credentials_and_endpoints() {
    let (simple, h1) = server(snapshot(ALIAS));
    let (addy, h2) = bearer(inventory(true, "Old", 0));
    let dir = fixture(&simple);
    let path = dir.path().join("mailops.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path,format!("{config}\n[providers.second]\ntype = \"addyio\"\napi_key_env = \"ADDYIO_API_KEY\"\nbase_url = \"{addy}\"\n")).unwrap();
    let o = run(&dir, &["aliases", "list", "--json"]);
    assert!(o.status.success(), "{o:?}");
    assert!(
        h1.join()
            .unwrap()
            .iter()
            .all(|r| !r.contains("mock-bearer"))
    );
    assert!(h2.join().unwrap().iter().all(|r| !r.contains(SECRET)));
}
