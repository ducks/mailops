//! End-to-end synthetic organization. Only the test dependency enables fixed
//! dummy credentials and numeric loopback ports. No operator environment.
use super::*;
use serde_json::{Value, json};
use std::fs;
const LIST: &str = "POST /v2/email/list-identities ";
const GET: &str = "GET /v2/email/identities/alerts.example.org ";
const DOM: &str = "GET /domains?count=500&offset=0 ";
const SIG: &str = "GET /senders?count=500&offset=0 ";
const EMPTY: &str = r#"{"TotalCount":0,"SenderSignatures":[]}"#;
const SECRETS: [&str; 6] = [
    "fixture-account-secret",
    "fixture-key",
    "fixture-session",
    "discard-me",
    "private@example.org",
    "Authorization:",
];
fn clean(text: &str) {
    for s in SECRETS {
        assert!(!text.contains(s), "sensitive fixture field exposed")
    }
}
fn ok(path: &'static str, body: Value) -> Reply {
    (path, 200, body.to_string())
}
fn ses(sign: bool) -> Vec<Reply> {
    vec![
        ok(
            LIST,
            json!({"EmailIdentities":[{"IdentityType":"EMAIL_ADDRESS","IdentityName":"Ops+sms@alerts.example.org","SendingEnabled":true}],"NextToken":"discard-me"}),
        ),
        ok(
            LIST,
            json!({"EmailIdentities":[{"IdentityName":"alerts.example.org","IdentityType":"DOMAIN","VerificationStatus":"SUCCESS"}]}),
        ),
        ok(
            GET,
            json!({"IdentityType":"DOMAIN","VerifiedForSendingStatus":true,"Tags":[{"Value":"discard-me"}],"DkimAttributes":{"SigningEnabled":sign,"Status":"SUCCESS","SigningAttributesOrigin":"AWS_SES","CurrentSigningKeyLength":"RSA_2048_BIT","Tokens":["z","a","a"],"SigningHostedZone":"dkim.example.org"},"MailFromAttributes":{"MailFromDomain":"bounce.alerts.example.org","MailFromDomainStatus":"SUCCESS","BehaviorOnMxFailure":"REJECT_MESSAGE"}}),
        ),
        ok(
            "GET /v2/email/identities/Ops%2Bsms%40alerts.example.org ",
            json!({"IdentityType":"EMAIL_ADDRESS","VerificationStatus":"SUCCESS","DkimAttributes":{"Status":"SUCCESS"}}),
        ),
    ]
}
fn pm(verified: bool) -> Vec<Reply> {
    vec![
        ok(
            DOM,
            json!({"TotalCount":1,"Domains":[{"ID":7,"Name":"Receipts.Example.org.","DKIMVerified":true,"WeakDKIM":false}]}),
        ),
        ok(
            "GET /domains/7 ",
            json!({"ID":7,"Name":"Receipts.Example.org.","DKIMHost":"active._domainkey.receipts.example.org","DKIMPendingHost":"later._domainkey.receipts.example.org","DKIMUpdateStatus":"Pending","DKIMTextValue":"discard-me","ReturnPathDomain":"bounce.receipts.example.org","ReturnPathDomainVerified":verified,"ReturnPathDomainCNAMEValue":"target.example.org."}),
        ),
        ok(
            SIG,
            json!({"TotalCount":1,"SenderSignatures":[{"ID":4,"EmailAddress":"billing@receipts.example.org","Confirmed":true,"Domain":"receipts.example.org","Name":"discard-me","ReplyToEmailAddress":"private@example.org"}]}),
        ),
    ]
}
fn invoke(d: &TempDir, args: &[&str], aws: Vec<Reply>, post: Vec<Reply>, code: i32) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mailops"));
    cmd.current_dir(d)
        .env_clear()
        .env("HOME", d.path())
        .env("PATH", d.path())
        .env("POSTMARK_ACCOUNT_TOKEN", "fixture-account-secret")
        .env("PM_TEST", "fixture-account-secret")
        .env("SIMPLELOGIN_API_KEY", SECRET)
        .env("GOOGLE_WORKSPACE_ACCESS_TOKEN", "mock-bearer")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_ENDPOINT_URL", "https://ignored.invalid");
    let mut handles = vec![];
    for (kind, replies, header) in [
        ("SES", aws, "authorization: aws4-hmac-sha256"),
        (
            "POSTMARK",
            post,
            "x-postmark-account-token: fixture-account-secret",
        ),
    ] {
        let port = if replies.is_empty() {
            "0".to_owned()
        } else {
            let (url, h) = authenticated_server(replies, header);
            handles.push((kind, h));
            url.rsplit_once(':').unwrap().1.to_owned()
        };
        cmd.env(format!("MAILOPS_TEST_{kind}_PORT"), port);
    }
    let o = cmd.args(args).arg("--json").output().unwrap();
    clean(&String::from_utf8_lossy(&o.stderr));
    clean(&String::from_utf8_lossy(&o.stdout));
    assert_eq!(o.status.code(), Some(code), "{args:?} {o:?}");
    for (kind, h) in handles {
        let requests = h.join().unwrap();
        for r in &requests {
            let header = r.to_ascii_lowercase();
            if kind == "SES" {
                assert!(header.contains("x-amz-security-token: fixture-session"));
                assert!(header.contains("/ses/aws4_request"));
                assert!(header.contains("/us-west-2/") || header.contains("/us-east-1/"));
            } else {
                assert!(r.starts_with("GET "));
                assert!(!header.contains("authorization:") && !header.contains("server-token"));
            }
        }
    }
    serde_json::from_slice(&o.stdout).unwrap()
}
fn dir(text: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("mailops.toml"), text).unwrap();
    d
}
const WEST: &str = "version=1\n[providers.west]\ntype='ses'\nregion='us-west-2'\n";
const PM: &str = "version=1\n[providers.receipts]\ntype='postmark'\n";
#[test]
fn transactional_walkthrough() {
    let d = TempDir::new().unwrap();
    let initial = invoke(
        &d,
        &[
            "senders",
            "list",
            "--provider",
            "ses",
            "--region",
            "us-west-2",
        ],
        ses(true),
        vec![],
        0,
    );
    let rows = &initial["ses"]["senders"];
    assert_eq!(rows[0]["dkim"]["selectors"], json!(["a", "z"]));
    assert_eq!(rows[0]["dkim"]["key_bits"], 2048);
    assert_eq!(rows[1]["address"], "Ops+sms@alerts.example.org");
    assert!(rows[1]["dkim"].is_null());
    println!("1. Inspected a domain and explicit SES address");
    invoke(
        &d,
        &[
            "import",
            "--provider",
            "ses",
            "--account",
            "alerts",
            "--region",
            "us-west-2",
            "--profile",
            "production",
        ],
        ses(true),
        vec![],
        0,
    );
    invoke(
        &d,
        &[
            "import",
            "--provider",
            "postmark",
            "--api-key-env",
            "PM_TEST",
            "--account",
            "receipts",
            "--merge",
        ],
        vec![],
        pm(true),
        0,
    );
    let path = d.path().join("mailops.toml");
    let toml = fs::read_to_string(&path).unwrap();
    clean(&toml);
    for field in [
        "production",
        "us-west-2",
        "PM_TEST",
        "previously_verified",
        "dkim_signing",
        "mx_failure",
        "Ops+sms",
        "billing@",
    ] {
        assert!(toml.contains(field), "{toml}")
    }
    assert!(!toml.contains("aliases") && !toml.contains("provider_resource_id"));
    println!("2. Imported two accounts without adopting resources");
    invoke(&d, &["validate"], vec![], vec![], 0);
    let plan = invoke(
        &d,
        &["plan", "--out", "review.plan"],
        ses(true),
        pm(true),
        0,
    );
    assert_eq!(plan["drift"], false);
    assert_eq!(plan["managed"], 0);
    clean(&fs::read_to_string(d.path().join("review.plan")).unwrap());
    println!("3. Clean plan, zero managed");
    let drift = invoke(&d, &["drift"], ses(false), pm(false), 4);
    assert_eq!(drift["actions"], json!([]));
    for key in ["dkim_signing", "return_path_status"] {
        assert!(drift["conflicts"].to_string().contains(key))
    }
    println!(
        "4. SES signing disabled\n5. Postmark return path no longer verified\n6. Drift exit 4, {}",
        drift["conflicts"]
    );
    let audit = invoke(&d, &["audit"], ses(false), pm(false), 0);
    assert_eq!(audit["accounts"]["alerts"]["counts"]["sender_drift"], 1);
    let health = invoke(
        &d,
        &["doctor", "--check", "sender.dkim,sender.return_path"],
        ses(false),
        pm(false),
        5,
    );
    assert_eq!(health["summary"]["fail"], 2);
    println!("7. Restore provider fixtures");
    assert_eq!(
        invoke(&d, &["drift"], ses(true), pm(true), 0)["drift"],
        false
    );
    println!("8. Clean comparison after restoration");
    fs::write(&path, toml.replace("us-west-2", "us-east-1")).unwrap();
    invoke(
        &d,
        &["apply", "review.plan", "--yes"],
        ses(true),
        pm(true),
        2,
    );
}
#[test]
fn validation_is_offline_and_strict() {
    let valid = format!(
        "{WEST}[providers.east]\ntype='ses'\nregion='us-east-1'\n[providers.pm]\ntype='postmark'\n[[senders.west]]\nkind='domain'\ndomain='EXAMPLE.ORG.'\n[[senders.east]]\nkind='domain'\ndomain='example.org'\n[[senders.pm]]\nkind='domain'\ndomain='example.org'\n"
    );
    let d = dir(&valid);
    invoke(&d, &["validate"], vec![], vec![], 0);
    let providers = invoke(&d, &["providers"], vec![], vec![], 0);
    for p in ["ses", "postmark"] {
        assert_eq!(providers[p]["senders"]["dkim"], "read_only");
        assert_eq!(providers[p]["alias_create"], "unsupported");
    }
    for extra in [
        "dkim_signing=true",
        "verification='verified'",
        "address='a@example.org'",
        "unknown_field=true",
        "return_path='bad'",
        "custom_return_path=false\nreturn_path='bounce.example.org'",
        "[[senders.pm]]\nkind='domain'\ndomain='example.org'",
        "[[senders.bad]]\nkind='domain'\ndomain='example.org'",
        "[[senders.west]]\nkind='email'\naddress='bad'",
        "[[senders.west]]\nkind='email'\naddress='a@example.org'\ndkim_signing=true",
        "[[senders.west]]\nkind='domain'",
        "[[senders.west]]\nkind='domain'\ndomain='bad.test'\nverification='unknown'",
    ] {
        invoke(
            &dir(&format!("{valid}{extra}")),
            &["validate"],
            vec![],
            vec![],
            2,
        );
    }
    for s in [
        WEST.replace("region", "foo"),
        WEST.replace("us-west-2", "us-other-4"),
        WEST.replace("region='us-west-2'", ""),
        format!("{WEST}base_url='http://127.0.0.1:1234'"),
        format!("{PM}base_url='https://untrusted.example.org'"),
        format!("{PM}profile='production'"),
        format!("{PM}region='us-west-2'"),
        format!("{WEST}api_key_env='TEST'"),
        format!("{WEST}aws_secret_access_key='discard-me'"),
    ] {
        invoke(&dir(&s), &["validate"], vec![], vec![], 2);
    }
}
fn domain_page() -> Reply {
    ok(
        LIST,
        json!({"EmailIdentities":[{"IdentityName":"alerts.example.org","IdentityType":"DOMAIN"}]}),
    )
}
fn one(detail: Value) -> Vec<Reply> {
    vec![domain_page(), ok(GET, detail)]
}
fn empty_domains() -> Reply {
    ok(DOM, json!({"TotalCount":0,"Domains":[]}))
}
fn empty_senders() -> Reply {
    (SIG, 200, EMPTY.into())
}
#[test]
fn no_truncated_ses_import_or_false_drift() {
    let d = dir(&format!(
        "{WEST}[[senders.west]]\nkind='domain'\ndomain='alerts.example.org'\n"
    ));
    let token = ses(true)[0].clone();
    let next = ok(
        LIST,
        json!({"EmailIdentities":[{"IdentityType":"DOMAIN","IdentityName":"example.org"}],"NextToken":"discard-me"}),
    );
    let mut failures = vec![
        vec![token, next],
        vec![
            ses(true)[0].clone(),
            ok(
                LIST,
                json!({"EmailIdentities":[{"IdentityType":"EMAIL_ADDRESS","IdentityName":"Ops+sms@alerts.example.org"}]}),
            ),
        ],
        vec![ok(LIST, json!({"EmailIdentities":[],"NextToken":"bad"}))],
        vec![ok(
            LIST,
            json!({"EmailIdentities":[{"IdentityType":"DOMAIN","IdentityName":"bad"}]}),
        )],
        vec![ok(LIST, json!({}))],
        vec![(LIST, 200, "{discard-me".into())],
        one(json!({})),
        one(json!({"IdentityType":"EMAIL_ADDRESS"})),
    ];
    for code in [401, 403, 404, 429, 500, 503] {
        failures.push(vec![
            domain_page(),
            (
                GET,
                code,
                r#"{"message":"discard-me","__type":"ExpiredTokenException"}"#.into(),
            ),
        ]);
    }
    let before = fs::read(d.path().join("mailops.toml")).unwrap();
    for script in failures {
        let response = invoke(&d, &["drift"], script.clone(), vec![], 3);
        assert!(response.get("drift").is_none());
        invoke(
            &d,
            &[
                "import",
                "--provider",
                "ses",
                "--merge",
                "--account",
                "west",
            ],
            script,
            vec![],
            3,
        );
        assert_eq!(fs::read(d.path().join("mailops.toml")).unwrap(), before);
    }
    let v = invoke(
        &d,
        &["drift"],
        vec![ok(LIST, json!({"EmailIdentities":[]}))],
        vec![],
        4,
    );
    assert!(v["conflicts"].to_string().contains("missing sender"));
}
#[test]
fn partial_assertions_default_and_external_signing() {
    let base = format!("{WEST}[[senders.west]]\nkind='domain'\ndomain='ALERTS.EXAMPLE.ORG.'\n");
    let d = dir(&base);
    for (status, normalized, exit) in [
        ("PENDING", "pending", 0),
        ("FAILED", "failed", 5),
        ("TEMPORARY_FAILURE", "temporary_failure", 3),
        ("NOT_STARTED", "not_started", 0),
        ("FUTURE", "unknown", 3),
        ("SUCCESS", "verified", 0),
    ] {
        let script = one(
            json!({"IdentityType":"DOMAIN","VerificationStatus":status,"DkimAttributes":{"SigningAttributesOrigin":"EXTERNAL","SigningEnabled":true,"Status":"SUCCESS"}}),
        );
        let v = invoke(
            &d,
            &["senders", "show", "alerts.example.org"],
            script.clone(),
            vec![],
            0,
        );
        let row = &v["west"]["senders"][0];
        assert_eq!(row["verification"], normalized);
        assert_eq!(row["return_path"]["mode"], "default");
        assert_eq!(row["dkim"]["origin"], "external");
        assert_eq!(row["dkim"]["selectors"], json!([]));
        invoke(&d, &["drift"], script.clone(), vec![], 0);
        let health = invoke(
            &d,
            &[
                "doctor",
                "--check",
                "sender.verification,sender.dkim,sender.return_path",
            ],
            script,
            vec![],
            exit,
        );
        assert_eq!(health["summary"]["skip"], 1);
        assert_eq!(health["results"][1]["status"], "pass");
    }
    let partial = dir(&format!(
        "{base}verification='verified'\ncustom_return_path=false\n"
    ));
    invoke(
        &partial,
        &["drift"],
        one(json!({"IdentityType":"DOMAIN"})),
        vec![],
        4,
    );
    invoke(&partial, &["drift"], ses(true), vec![], 4);
    let custom = dir(&format!(
        "{base}return_path='bounce.alerts.example.org'\nreturn_path_status='verified'\nmx_failure='reject'\n"
    ));
    invoke(
        &custom,
        &["doctor", "--check", "sender.return_path"],
        one(json!({"IdentityType":"DOMAIN"})),
        vec![],
        5,
    );
    let v = invoke(
        &custom,
        &["drift"],
        one(
            json!({"MailFromAttributes":{"MailFromDomain":"new.alerts.example.org","MailFromDomainStatus":"FAILED","BehaviorOnMxFailure":"USE_DEFAULT_VALUE"}}),
        ),
        vec![],
        4,
    );
    assert_eq!(v["conflicts"].as_array().unwrap().len(), 3);
}
#[test]
fn postmark_pagination_confirmation_details_and_filters() {
    let d = TempDir::new().unwrap();
    let script = vec![
        ok(
            DOM,
            json!({"TotalCount":2,"Domains":[{"ID":1,"Name":"one.example.org","DKIMHost":"","ReturnPathDomain":null,"WeakDKIM":true}]}),
        ),
        ok(
            "GET /domains?count=500&offset=1 ",
            json!({"TotalCount":2,"Domains":[{"ID":2,"Name":"two.example.org","DKIMHost":"","ReturnPathDomain":""}]}),
        ),
        ok(
            SIG,
            json!({"TotalCount":2,"SenderSignatures":[{"ID":1,"EmailAddress":"a@one.example.org"}]}),
        ),
        ok(
            "GET /senders/1 ",
            json!({"ID":1,"EmailAddress":"a@one.example.org","Confirmed":false,"ConfirmationPersonalNote":"discard-me"}),
        ),
        ok(
            "GET /senders?count=500&offset=1 ",
            json!({"TotalCount":2,"SenderSignatures":[{"ID":2,"EmailAddress":"b@two.example.org","Confirmed":true}]}),
        ),
    ];
    let v = invoke(
        &d,
        &[
            "import",
            "--provider",
            "postmark",
            "--domain",
            "ONE.example.org.",
        ],
        vec![],
        script.clone(),
        0,
    );
    assert_eq!(v["imported_senders"], 2);
    let path = d.path().join("mailops.toml");
    let text = fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("unverified")
            && text.contains("dkim_weak = true")
            && text.contains("custom_return_path = false")
            && !text.contains("two.example.org")
    );
    invoke(&d, &["drift"], vec![], script.clone(), 0);
    invoke(
        &d,
        &[
            "import",
            "--provider",
            "postmark",
            "--merge",
            "--address",
            "b@two.example.org",
        ],
        vec![],
        script,
        0,
    );
    let text = fs::read_to_string(path).unwrap();
    assert!(text.contains("b@two.example.org") && text.contains("a@one.example.org"));
    clean(&text);
}
#[test]
fn postmark_rejects_changing_or_partial_inventories_and_redirects() {
    let d = TempDir::new().unwrap();
    let first = ok(
        SIG,
        json!({"TotalCount":2,"SenderSignatures":[{"ID":1,"Confirmed":true,"EmailAddress":"a@example.org"}]}),
    );
    let offset = "GET /senders?count=500&offset=1 ";
    for last in [
        json!({"TotalCount":2,"SenderSignatures":[]}),
        json!({"TotalCount":3,"SenderSignatures":[{}]}),
        json!({"TotalCount":2,"SenderSignatures":[{"ID":1,"Confirmed":true,"EmailAddress":"a@example.org"}]}),
        json!({"TotalCount":2,"SenderSignatures":[{"ID":2,"Confirmed":true,"EmailAddress":"a@EXAMPLE.org."}]}),
    ] {
        invoke(
            &d,
            &["import", "--provider", "postmark"],
            vec![],
            vec![empty_domains(), first.clone(), ok(offset, last)],
            3,
        );
    }
    for code in [200, 301, 401, 403, 422, 429, 502, 503] {
        invoke(
            &d,
            &["import", "--provider", "postmark"],
            vec![],
            vec![
                empty_domains(),
                (
                    SIG,
                    code,
                    r#"{"ErrorCode":10,"Message":"discard-me"}"#.into(),
                ),
            ],
            3,
        );
    }
    for bad in ["not json", "{}", "null", r#"{"TotalCount":1,"Domains":[]}"#] {
        invoke(
            &d,
            &["import", "--provider", "postmark"],
            vec![],
            vec![(DOM, 200, bad.into())],
            3,
        );
    }
    invoke(
        &d,
        &["import", "--provider", "postmark"],
        vec![],
        vec![
            pm(true)[0].clone(),
            ("GET /domains/7 ", 404, "discard-me".into()),
        ],
        3,
    );
    assert!(!d.path().join("mailops.toml").exists());
    invoke(
        &d,
        &["import", "--provider", "postmark"],
        vec![],
        vec![empty_domains(), empty_senders()],
        0,
    );
}
#[test]
fn mixed_readonly_conflict_stops_simplelogin_preflight() {
    let (url, h) = server(manage_then_observe(2));
    let d = fixture(&url);
    assert!(run(&d, &["manage", KEY]).status.success());
    let (google, g) = bearer(vec![
        ok(
            "GET /admin/directory/v1/users?",
            json!({"kind":"admin#directory#users","users":[]})
        );
        2
    ]);
    let path = d.path().join("mailops.toml");
    let old = fs::read_to_string(&path).unwrap();
    fs::write(&path,format!("{}\n[providers.work]\ntype='google-workspace'\nbase_url='{google}'\napi_key_env='GOOGLE_WORKSPACE_ACCESS_TOKEN'\n[providers.pm]\ntype='postmark'\n[providers.ses]\ntype='ses'\nregion='us-east-1'\n[[senders.ses]]\nkind='domain'\ndomain='alerts.example.org'\ndkim_signing=true\n",old.replace("enabled = true","enabled = false"))).unwrap();
    let p = invoke(&d, &["plan", "--out", "p.plan"], ses(false), pm(true), 0);
    assert_eq!(p["actions"][0]["operation"], "toggle");
    assert_eq!(p["conflicts"].as_array().unwrap().len(), 1);
    let e = invoke(&d, &["apply", "p.plan", "--yes"], ses(false), pm(true), 2);
    assert!(e["error"].as_str().unwrap().contains("conflicts"), "{e}");
    assert!(h.join().unwrap().iter().all(|r| r.starts_with("GET ")));
    g.join().unwrap();
}

#[test]
fn active_dns_evidence_is_independent_and_mx_is_outbound_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir(&format!(
        "{WEST}[providers.pm]\ntype='postmark'\n[[senders.west]]\nkind='domain'\ndomain='alerts.example.org'\n[[senders.pm]]\nkind='domain'\ndomain='receipts.example.org'"
    ));
    let dig = d.path().join("dig");
    fs::write(&dig,r#"#!/bin/sh
echo ';; status: NOERROR,'
echo "$8 ${10}" >> queries
if [ "$8" = active._domainkey.receipts.example.org. ]; then
    echo ';; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 0'
    exit 0
fi
echo 'bounce.receipts.example.org. 60 IN CNAME target.example.org.'
echo 'bounce.alerts.example.org. 60 IN MX 10 feedback-smtp.us-west-2.amazonses.com.'
for key in a z; do
    echo "$key._domainkey.alerts.example.org. 60 IN CNAME key.example.org."
done
echo 'key.example.org. 60 IN TXT "v=DKIM1; k=ed25519; p=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="'
"#).unwrap();
    fs::set_permissions(&dig, fs::Permissions::from_mode(0o700)).unwrap();
    let v = invoke(
        &d,
        &[
            "doctor",
            "--check",
            "sender.dkim,dns.dkim,dns.mx,sender.return_path_dns",
        ],
        ses(true),
        pm(true),
        5,
    );
    let results = v["results"].as_array().unwrap();
    for (account, id, status) in [
        ("west", "dns.dkim", "pass"),
        ("pm", "dns.dkim", "fail"),
        ("pm", "sender.dkim", "warn"),
        ("west", "sender.return_path_dns", "pass"),
        ("pm", "sender.return_path_dns", "pass"),
        ("west", "dns.mx", "skip"),
    ] {
        assert!(
            results
                .iter()
                .any(|r| r["account"] == account && r["id"] == id && r["status"] == status),
            "{v}"
        );
    }
    let queries = fs::read_to_string(d.path().join("queries")).unwrap();
    assert!(queries.contains("active._domainkey.") && !queries.contains("later._domainkey."));
    assert!(!v.to_string().contains("billing@"));
    let selected = invoke(
        &d,
        &[
            "doctor",
            "--offline",
            "--check",
            "sender",
            "--domain",
            "alerts.example.org",
        ],
        vec![],
        vec![],
        0,
    );
    assert_eq!(selected["summary"]["skip"], 4);
    assert!(selected["accounts"].get("pm").is_none());
}
#[test]
fn history_distinguishes_subjects_regions_and_preserves_return_path_across_outages() {
    let config = format!("{WEST}[[senders.west]]\nkind='domain'\ndomain='alerts.example.org'");
    let d = dir(&config);
    let check = |script, code| {
        invoke(
            &d,
            &["doctor", "--check", "sender.return_path", "--history"],
            script,
            vec![],
            code,
        )["history"]["events"]
            .clone()
    };
    assert_eq!(check(ses(true), 0), json!([]));
    assert_eq!(
        check(vec![(LIST, 503, "discard-me".into())], 3)[0]["status"],
        "unknown"
    );
    let mut changed = ses(true);
    changed[2].2 = changed[2].2.replace("bounce.", "other.");
    let recovered = check(changed.clone(), 0);
    assert_eq!(recovered[0]["sender_changed"], true);
    assert_eq!(recovered[0]["previous"], "unknown");
    assert_eq!(check(changed.clone(), 0), json!([]));
    fs::write(
        d.path().join("mailops.toml"),
        config.replace("west-2", "east-1"),
    )
    .unwrap();
    assert_eq!(check(ses(true), 0), json!([]));
    for entry in fs::read_dir(d.path().join(".mailops/health")).unwrap() {
        let body = fs::read_to_string(entry.unwrap().path().join("history.json")).unwrap();
        clean(&body);
        assert!(!body.contains('@') && !body.contains("bounce.") && !body.contains("other."));
    }
}
#[test]
fn multiple_accounts_same_domain_distinct_health_and_drift() {
    let d = dir(&format!(
        "{WEST}[providers.east]\ntype='ses'\nregion='us-east-1'\n[providers.pm]\ntype='postmark'\n[[senders.west]]\nkind='domain'\ndomain='alerts.example.org'\n[[senders.east]]\nkind='domain'\ndomain='alerts.example.org'\n[[senders.pm]]\nkind='domain'\ndomain='alerts.example.org'"
    ));
    let both = || [ses(false), ses(true)].concat();
    let provider = || {
        pm(true)
            .into_iter()
            .map(|(p, c, b)| {
                (
                    p,
                    c,
                    b.replace("Receipts.", "Alerts.")
                        .replace("receipts.", "alerts."),
                )
            })
            .collect()
    };
    let flags = [
        "doctor",
        "--domain",
        "alerts.example.org",
        "--check",
        "sender.dkim",
        "--history",
    ];
    let v = invoke(&d, &flags, both(), provider(), 5);
    let events = v["history"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        events.iter().any(|e| e["region"] == "us-east-1"
            && e["provider"] == "ses"
            && e["account"] == "east")
    );
    assert!(events.iter().any(|e| e["provider"] == "postmark"));
    let v = invoke(&d, &flags, both(), provider(), 5);
    assert_eq!(v["history"]["events"], json!([]));
    let v = invoke(&d, &flags, [ses(true), ses(true)].concat(), provider(), 0);
    assert_eq!(v["history"]["events"][0]["status"], "pass");
    invoke(&d, &["drift"], both(), provider(), 0);
}

#[test]
fn explicit_ses_email_return_path_and_selector_assertions() {
    let d = dir(&format!(
        "{WEST}[[senders.west]]\nkind='domain'\ndomain='alerts.example.org'\ndkim_selectors=['Z','a']\ndkim_key_bits=2048\ndkim_origin='managed'\n[[senders.west]]\nkind='email'\naddress='Ops+sms@alerts.example.org'\nreturn_path='mail.alerts.example.org'\n"
    ));
    let mut fixture = ses(true);
    fixture[3].2=json!({"IdentityType":"EMAIL_ADDRESS","MailFromAttributes":{"MailFromDomain":"mail.alerts.example.org","BehaviorOnMxFailure":"USE_DEFAULT_VALUE","MailFromDomainStatus":"SUCCESS"}}).to_string();
    invoke(&d, &["drift"], fixture.clone(), vec![], 0);
    fixture[2].2 = fixture[2]
        .2
        .replace("AWS_SES", "AWS_SES_US_EAST_1")
        .replace("2048", "1024")
        .replace("\"z\"", "\"other\"");
    let diff = invoke(&d, &["drift"], fixture, vec![], 4);
    assert_eq!(diff["conflicts"].as_array().unwrap().len(), 3);
}

#[test]
fn postmark_merge_preserves_inbound_and_open_world_data() {
    let d = dir(&format!("{EXAMPLE}\n[health.defaults]\nisolate=true\n"));
    let args = [
        "import",
        "--provider",
        "postmark",
        "--merge",
        "--domain",
        "receipts.example.org",
    ];
    invoke(&d, &args, vec![], pm(true), 0);
    let path = d.path().join("mailops.toml");
    let before = fs::read_to_string(&path).unwrap();
    assert!(before.contains("General inquiries") && before.contains("isolate = true"));
    invoke(&d, &args, vec![], pm(true), 0);
    assert_eq!(fs::read_to_string(&path).unwrap(), before);
    invoke(&d, &args, vec![], vec![(DOM, 403, "discard-me".into())], 3);
    assert_eq!(fs::read_to_string(&path).unwrap(), before);
    let v = invoke(
        &d,
        &["senders", "list", "--domain", "receipts.example.org"],
        vec![],
        pm(true),
        0,
    );
    assert_eq!(v["postmark"]["senders"].as_array().unwrap().len(), 2);
    assert!(v.get("simplelogin").is_none());
}
