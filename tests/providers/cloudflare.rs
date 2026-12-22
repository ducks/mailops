use super::*;
use serde_json::json;
const ZONE: &str = "/client/v4/zones/11111111111111111111111111111111";
fn inventory(action: &str, enabled: bool) -> Vec<Reply> {
    let rule = |i: usize| json!({"id":format!("{i:032x}"),"name":"Inbox","enabled":enabled,"matchers":[{"type":"literal","field":"to","value":format!("a{i}@example.org")}],"actions":[{"type":action,"value":["box@example.com"]}]});
    vec![
 ("GET /client/v4/zones/11111111111111111111111111111111 ",200,json!({"success":true,"result":{"id":"11111111111111111111111111111111","account":{"id":"22222222222222222222222222222222"},"name":"example.org","status":"active"}}).to_string()),
 ("GET /client/v4/accounts/22222222222222222222222222222222/email/routing/addresses?page=1",200,json!({"success":true,"result":[{"id":"33333333333333333333333333333333","email":"box@example.com","verified":"today"}],"result_info":{"page":1,"total_count":1}}).to_string()),
 ("GET /client/v4/zones/11111111111111111111111111111111/email/routing/rules/catch_all",200,json!({"success":true,"result":{"id":"catch","enabled":true,"matchers":[{"type":"all"}],"actions":[{"type":"drop"}]}}).to_string()),
 ("GET /client/v4/zones/11111111111111111111111111111111/email/routing/rules?page=1",200,json!({"success":true,"result":[rule(1)],"result_info":{"page":1,"total_count":2,"total_pages":2}}).to_string()),
 ("GET /client/v4/zones/11111111111111111111111111111111/email/routing/rules?page=2",200,json!({"success":true,"result":[rule(2)],"result_info":{"page":2,"total_count":2,"total_pages":2}}).to_string())]
}
#[test]
fn cloudflare_asserts_routes_without_writes() {
    let mut script = inventory("forward", true);
    script.extend(inventory("forward", true));
    script.extend(inventory("forward", false));
    let (url, h) = bearer(script);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &[
            "import",
            "--provider",
            "cloudflare",
            "--base-url",
            &format!("{url}{ZONE}"),
        ],
    );
    assert!(o.status.success(), "{o:?}");
    assert!(run(&dir, &["plan"]).status.success());
    let o = run(&dir, &["drift"]);
    assert_eq!(o.status.code(), Some(4), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("read-only"));
    h.join().unwrap();
}
#[test]
fn workers_do_not_become_forwarding_rules() {
    let (url, h) = bearer(inventory("worker", true));
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &[
            "import",
            "--provider",
            "cloudflare",
            "--base-url",
            &format!("{url}{ZONE}"),
        ],
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(!dir.path().join("mailops.toml").exists());
    h.join().unwrap();
}
