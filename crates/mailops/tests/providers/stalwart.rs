use super::*;
use serde_json::{Value, json};
fn reply(method: &str, body: Value) -> Reply {
    (
        "POST /jmap/ ",
        200,
        json!({"methodResponses":[[method,body,"m"]]}).to_string(),
    )
}
fn inventory(enable: bool) -> Vec<Reply> {
    let mut replies = vec![
        reply(
            "x:Domain/query",
            json!({"ids":["d"],"position":0,"total":1,"queryState":"d1"}),
        ),
        reply(
            "x:Domain/get",
            json!({"state":"d1","list":[{"id":"d","name":"mail.example.org","catchAllAddress":"box@mail.example.org"}],"notFound":[]}),
        ),
    ];
    for (position,row) in [json!({"id":"g","@type":"Group"}),json!({"id":"u","@type":"User","emailAddress":"box@mail.example.org","aliases":{"k":{"name":"hello","domainId":"d","enable":enable,"description":"Hello"}},"credentials":"private@example.org"})].into_iter().enumerate(){
 replies.push(reply("x:Account/query",json!({"ids":[row["id"]],"position":position,"total":2,"queryState":"a1"})));
 replies.push(reply("x:Account/get",json!({"state":"a1","list":[row],"notFound":[]})));
 }
    replies
}
#[test]
fn jmap_only_reads_projected_management_objects() {
    let mut script = inventory(true);
    script.extend(inventory(true));
    script.extend(inventory(false));
    let (url, h) = bearer(script);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", "stalwart", "--base-url", &url],
    );
    assert!(o.status.success(), "{o:?}");
    let c = std::fs::read_to_string(dir.path().join("mailops.toml")).unwrap();
    assert!(c.contains("Hello") && c.contains("box_u") && !c.contains("private@example.org"));
    assert!(run(&dir, &["plan"]).status.success());
    assert_eq!(run(&dir, &["drift"]).status.code(), Some(4));
    for request in h.join().unwrap() {
        let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["methodCalls"].as_array().unwrap().len(), 1);
        let call = &body["methodCalls"][0];
        match call[0].as_str().unwrap() {
            "x:Account/query" | "x:Domain/query" => assert_eq!(call[1]["calculateTotal"], true),
            "x:Account/get" => assert_eq!(
                call[1]["properties"],
                json!(["id", "@type", "emailAddress", "aliases"])
            ),
            "x:Domain/get" => assert_eq!(
                call[1]["properties"],
                json!(["id", "name", "catchAllAddress"])
            ),
            _ => panic!("unexpected JMAP method"),
        }
    }
}
#[test]
fn jmap_error_does_not_export_partial_inventory() {
    let mut script = inventory(true);
    script[5] = reply(
        "error",
        json!({"type":"forbidden","description":"mock-bearer"}),
    );
    let (url, h) = bearer(script);
    let dir = TempDir::new().unwrap();
    assert_eq!(
        run(
            &dir,
            &["import", "--provider", "stalwart", "--base-url", &url]
        )
        .status
        .code(),
        Some(3)
    );
    assert!(!dir.path().join("mailops.toml").exists());
    h.join().unwrap();
}
