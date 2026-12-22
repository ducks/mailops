use super::*;
use serde_json::{Value, json};
fn get(path: &'static str, data: Value) -> Reply {
    (path, 200, data.to_string())
}
fn base(provider: &str, url: String) -> String {
    if provider == "proton" {
        format!("{url}/tenant/v2")
    } else {
        url
    }
}
fn roundtrip(provider: &str, script: Vec<Reply>, changed: Vec<Reply>, needle: &str) {
    let mut replies = script.clone();
    replies.extend(script.clone());
    replies.extend(script.clone());
    replies.extend(script);
    replies.extend(changed);
    let (url, h) = bearer(replies);
    let url = base(provider, url);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", provider, "--base-url", &url],
    );
    assert!(o.status.success(), "{o:?}");
    let c = std::fs::read_to_string(dir.path().join("mailops.toml")).unwrap();
    assert!(
        c.contains(needle) && !c.contains("private@example.org") && !c.contains("mock-bearer"),
        "{c}"
    );
    let o = run(&dir, &["identities", "list", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(!v[provider].as_array().unwrap().is_empty());
    let o = run(&dir, &["audit", "--json"]);
    assert!(o.status.success(), "{o:?}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(
        v["accounts"][provider]["inventory"]["identities"]
            .as_u64()
            .unwrap()
            > 0
    );
    let o = run(&dir, &["drift"]);
    assert!(o.status.success(), "{o:?}");
    let o = run(&dir, &["drift", "--json"]);
    assert_eq!(o.status.code(), Some(4), "{o:?}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["actions"], json!([]));
    h.join().unwrap();
}
fn reject(provider: &str, replies: Vec<Reply>) {
    let (url, h) = bearer(replies);
    let url = base(provider, url);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &["import", "--provider", provider, "--base-url", &url],
    );
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(!dir.path().join("mailops.toml").exists());
    h.join().unwrap();
}
fn session(url: &str) -> Reply {
    get(
        "GET /jmap/session",
        json!({"apiUrl":url,"primaryAccounts":{},"accounts":{"u":{"accountCapabilities":{"https://www.fastmail.com/dev/maskedemail":{}}}}}),
    )
}
#[test]
fn fastmail_preserves_mask_states_and_pins_origin() {
    let rows = |state: &str| {
        vec![
            session("FIXTURE_ORIGIN/jmap/api/"),
            get(
                "POST /jmap/api/",
                json!({"methodResponses":[["MaskedEmail/get",{"accountId":"u","list":[{"id":"m","email":"masked@example.org","state":state,"description":"Shop","url":"private@example.org"}],"notFound":[]},"m"]]}),
            ),
        ]
    };
    roundtrip(
        "fastmail",
        rows("disabled"),
        rows("enabled"),
        "masked_email",
    );
    reject("fastmail", vec![session("https://untrusted.example.org/")]);
}
#[test]
fn workspace_manages_no_directory_writes() {
    let pages = |suspended: bool| {
        vec![
            get(
                "GET /admin/directory/v1/users?customer=my_customer",
                json!({"kind":"admin#directory#users","users":[{"id":"1","primaryEmail":"person@example.org","suspended":suspended,"aliases":["contact@example.org"],"nonEditableAliases":["hello@example.org"]}],"nextPageToken":"next"}),
            ),
            get(
                "GET /admin/directory/v1/users?",
                json!({"kind":"admin#directory#users","users":[{"id":"2","primaryEmail":"two@example.org","suspended":false}]}),
            ),
        ]
    };
    roundtrip(
        "google-workspace",
        pages(false),
        pages(true),
        "aliases.hello",
    );
    let mut repeated = pages(false);
    repeated[1] = repeated[0].clone();
    reject("google-workspace", repeated);
}
#[test]
fn gmail_import_keeps_senders_separate_from_forwarding() {
    let settings = |enabled: bool| {
        vec![
            get(
                "GET /gmail/v1/users/me/settings/sendAs?fields=",
                json!({"sendAs":[{"sendAsEmail":"me@example.org","isPrimary":true,"isDefault":true,"signature":"private@example.org"},{"sendAsEmail":"other@example.org","verificationStatus":"pending"}]}),
            ),
            get(
                "GET /gmail/v1/users/me/settings/forwardingAddresses?",
                json!({"forwardingAddresses":[{"forwardingEmail":"dest@example.org","verificationStatus":"accepted"}]}),
            ),
            get(
                "GET /gmail/v1/users/me/settings/autoForwarding",
                json!({"enabled":enabled,"emailAddress":"dest@example.org","disposition":"archive"}),
            ),
            get(
                "GET /gmail/v1/users/me/settings/filters?fields=filter(action/forward)",
                json!({"filter":[{"action":{"forward":"dest@example.org"}},{"criteria":{"from":"private@example.org"}}]}),
            ),
        ]
    };
    roundtrip(
        "gmail",
        settings(true),
        settings(false),
        "filter_destinations",
    );
    reject("gmail", vec![get("GET /gmail/", json!({"sendAs":[]}))]);
}

#[test]
fn graph_pins_continuation_and_tracks_proxy_assignments() {
    let first = |url: &str| {
        get(
            "GET /v1.0/users?$select=id,accountEnabled,proxyAddresses",
            json!({"value":[{"id":"a","accountEnabled":true,"proxyAddresses":[]}],"@odata.nextLink":url}),
        )
    };
    let pages = |alias: &str| {
        vec![
            first("FIXTURE_ORIGIN/v1.0/users?$skiptoken=x"),
            get(
                "GET /v1.0/users?$skiptoken=x",
                json!({"value":[{"id":"b","accountEnabled":true,"proxyAddresses":["SMTP:box@example.org",alias,"SIP:private@example.org"]}]}),
            ),
        ]
    };
    roundtrip(
        "microsoft365",
        pages("smtp:hello@example.org"),
        pages("smtp:other@example.org"),
        "aliases.hello",
    );
    reject(
        "microsoft365",
        vec![first(
            "https://untrusted.example.org/v1.0/users?$skiptoken=x",
        )],
    );
}
#[test]
fn proton_scim_reports_users_not_mailboxes() {
    let pages = |active: bool| {
        vec![
            get(
                "GET /tenant/v2/Users?startIndex=1",
                json!({"totalResults":2,"startIndex":1,"itemsPerPage":1,"Resources":[{"id":"a==","userName":"person@example.org","active":active}]}),
            ),
            get(
                "GET /tenant/v2/Users?startIndex=2",
                json!({"totalResults":2,"startIndex":2,"itemsPerPage":1,"Resources":[{"id":"b==","userName":"second@example.org","active":true}]}),
            ),
        ]
    };
    roundtrip("proton", pages(true), pages(false), "directory_user");
    let mut missing = pages(false);
    missing[1].2 = missing[0].2.clone();
    reject("proton", missing);
}

#[test]
fn filtered_proton_import_never_exports_other_users() {
    let (url, h) = bearer(vec![get(
        "GET /tenant/v2/Users",
        json!({"totalResults":2,"startIndex":1,"itemsPerPage":2,"Resources":[{"id":"a","userName":"person@example.org","active":true},{"id":"b","userName":"private@example.org","active":false}]}),
    )]);
    let dir = TempDir::new().unwrap();
    let o = run(
        &dir,
        &[
            "import",
            "--provider",
            "proton",
            "--base-url",
            &base("proton", url),
            "--alias",
            "person@example.org",
        ],
    );
    assert!(o.status.success(), "{o:?}");
    let c = std::fs::read_to_string(dir.path().join("mailops.toml")).unwrap();
    assert!(c.contains("person@example.org") && !c.contains("private@example.org"));
    let requests = h.join().unwrap();
    assert!(requests[0].contains("application/scim+json"));
}
