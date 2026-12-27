use super::*;
async fn inspect(r: &impl Resolver, d: &str, c: Check, s: &DomainHealth) -> Verdict {
    super::inspect(r, d, c, s, &mut Map::new()).await
}
const ROOT: &str = "mail.example.org";

#[derive(Default)]
struct Fixture(Map<Vec<String>>);
impl Fixture {
    fn rr(mut self, name: &str, kind: &str, data: &str) -> Self {
        self.0
            .entry(format!("{kind} {name}"))
            .or_default()
            .push(data.into());
        self
    }
    fn txt(self, name: &str, data: &str) -> Self {
        self.rr(name, "TXT", data)
    }
    async fn check(&self, c: Check) -> Status {
        inspect(self, ROOT, c, &DomainHealth::default()).await.0
    }
}
impl Resolver for Fixture {
    async fn lookup(&self, name: &str, kind: &str) -> Query<Vec<String>> {
        if name == "timeout.example.org" {
            return Err(unavailable());
        }
        Ok(self
            .0
            .get(&format!("{kind} {name}"))
            .cloned()
            .unwrap_or_default())
    }
}

#[test]
fn dig_answer_chains_chunks_and_negative_results() {
    let body = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42\ns._domainkey.example.org. 10 IN CNAME managed.example.com.\nmanaged.example.com. 60 IN TXT \"v=DKIM1; \" \"p=abc\"\n";
    assert_eq!(
        answers(body, "s._domainkey.example.org", "TXT", false).unwrap(),
        ["v=DKIM1; p=abc"]
    );
    assert!(
        answers(";; status: NXDOMAIN,", ROOT, "MX", false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        answers(";; status: SERVFAIL,", ROOT, "MX", false)
            .unwrap_err()
            .0,
        Unknown
    );
}

#[tokio::test]
async fn mx_null_malformed_unresolved_transient_and_declared() {
    let empty = Fixture::default();
    assert_eq!(empty.check(MX).await, Fail);
    for mx in ["0 .", "10 127.0.0.1", "-1 broken", "10 mail.example.com."] {
        assert_eq!(Fixture::default().rr(ROOT, "MX", mx).check(MX).await, Fail);
    }
    let r = Fixture::default().rr(ROOT, "MX", "10 timeout.example.org.");
    assert_eq!(r.check(MX).await, Unknown);
    let r = Fixture::default().rr(ROOT, "MX", "10 mx.example.org.").rr(
        "mx.example.org",
        "AAAA",
        "2001:db8::1",
    );
    let mut s = DomainHealth {
        expected_mx: vec!["10 mx.example.org".into()],
        ..Default::default()
    };
    assert_eq!(inspect(&r, ROOT, MX, &s).await.0, Pass);
    s.expected_mx = vec!["20 mx.example.org".into()];
    assert_eq!(inspect(&r, ROOT, MX, &s).await.0, Fail);
}

#[tokio::test]
async fn spf_recursive_redirects_and_terminal_terms() {
    let f = |txt: &str| Fixture::default().txt(ROOT, txt);
    for (txt, expected) in [
        ("v=spf1 invalid -all", Fail),
        ("v=spf1 ip4:192.0.2.0/33 -all", Fail),
        ("v=spf1 a:timeout.example.org -all", Unknown),
        ("v=spf1 ip4:999.0.0.0 -all", Fail),
        ("v=spf1 include:missing.example.org -all", Fail),
        ("v=spf1 redirect=timeout.example.org", Unknown),
        ("v=spf1 exists:%{i}.example.org -all", Unknown),
        ("v=spf1 -all redirect=timeout.example.org", Pass),
        ("v=spf1 +all include:timeout.example.org", Warn),
        ("V=SPF1 -ALL", Pass),
    ] {
        assert_eq!(f(txt).check(SPF).await, expected, "{txt}")
    }
    assert_eq!(
        f("v=spf1 -all").txt(ROOT, "v=spf1 ~all").check(SPF).await,
        Fail
    );
    let nested = "v=spf1 include:_spf.example.com -all";
    assert_eq!(
        f(nested)
            .txt("_spf.example.com", "v=spf1 redirect=mail.example.org")
            .check(SPF)
            .await,
        Fail
    );
    assert_eq!(
        f(nested)
            .txt("_spf.example.com", "v=spf1 redirect=send.example.org")
            .txt("send.example.org", "v=spf1 +all")
            .check(SPF)
            .await,
        Warn
    );
    assert_eq!(
        f("v=spf1 -include:x.example.org redirect=timeout.example.org")
            .txt("x.example.org", "v=spf1 +all")
            .check(SPF)
            .await,
        Pass
    );
}

#[tokio::test]
async fn spf_limits_count_evaluated_terms_not_ips_or_trailing_includes() {
    let test = |n| {
        Fixture::default()
            .rr(ROOT, "A", "192.0.2.1")
            .txt(ROOT, &format!("v=spf1 {}-all", "a ".repeat(n)))
    };
    assert_eq!(test(10).check(SPF).await, Pass);
    assert_eq!(test(11).check(SPF).await, Warn);
    let mut chain = Fixture::default().txt(ROOT, "v=spf1 redirect=x0.example.org");
    for i in 0..10 {
        chain = chain.txt(
            &format!("x{i}.example.org"),
            &format!("v=spf1 redirect=x{}.example.org", i + 1),
        )
    }
    let result = inspect(&chain, ROOT, SPF, &DomainHealth::default()).await;
    assert_eq!(result.0, Fail);
    assert!(result.1.contains("ten DNS terms"));
    let ips = format!(
        "v=spf1 {}-all {}",
        "ip4:192.0.2.1 ".repeat(16),
        "include:absent.example.org ".repeat(12)
    );
    assert_eq!(Fixture::default().txt(ROOT, &ips).check(SPF).await, Pass)
}

#[tokio::test]
async fn dmarc_inheritance_alignment_and_reporting() {
    for (txt, status) in [
        ("v=DMARC1; p=reject; sp=none", Warn),
        (
            "v=DMARC1; p=none; sp=reject; aspf=s; adkim=r; rua=mailto:reports@example.org",
            Pass,
        ),
        ("v=DMARC1; p=reject; t=y", Warn),
        ("v=DMARC1; p=reject; rua=not-an-address", Fail),
        ("v=DMARC1; p=reject; aspf=z", Fail),
        ("v=DMARC1; p=none; p=reject", Fail),
        ("v=DMARC1; sp=none", Fail),
    ] {
        let f = Fixture::default().txt("_dmarc.example.org", txt);
        let result = inspect(&f, ROOT, DMARC, &DomainHealth::default()).await;
        assert_eq!(result.0, status, "{txt}");
        assert!(!result.1.contains('@'));
    }
    for check in [SPF, DMARC] {
        assert_eq!(Fixture::default().check(check).await, Warn);
        let s = DomainHealth {
            policy: Policy {
                require_spf: Some(true),
                require_dmarc: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(inspect(&Fixture::default(), ROOT, check, &s).await.0, Fail);
    }
}

#[tokio::test]
async fn dkim_selector_key_formats_and_revocation() {
    let f = Fixture::default();
    assert_eq!(f.check(DKIM).await, Skip);
    let mut s = DomainHealth::default();
    s.policy.require_dkim = Some(true);
    assert_eq!(inspect(&f, ROOT, DKIM, &s).await.0, Unknown);
    s.selectors.push("key1".into());
    assert_eq!(inspect(&f, ROOT, DKIM, &s).await.0, Fail);
    for (txt, status) in [
        ("v=DKIM1; p=", Fail),
        ("v=DKIM1; p=not-base64", Fail),
        ("v=DKIM1; k=rsa; p=YWJj", Fail),
        ("v=DKIM1; k=ed25519; p=YWJj", Fail),
        (
            "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
            Pass,
        ),
    ] {
        let r = Fixture::default().txt("key1._domainkey.mail.example.org", txt);
        assert_eq!(inspect(&r, ROOT, DKIM, &s).await.0, status);
    }
}

#[tokio::test]
async fn dkim_rsa_key_size_is_reported() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    // Synthetic SubjectPublicKeyInfo with a 1024-bit modulus. Only the DER shape is relevant.
    let mut data = vec![
        0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5,
        0, 3, 0x81, 0x8d, 0, 0x30, 0x81, 0x89, 2, 0x81, 0x81, 0,
    ];
    data.extend([0xab; 128]);
    data.extend([2, 3, 1, 0, 1]);
    let txt = format!("v=DKIM1; k=rsa; p={}", STANDARD.encode(data));
    let r = Fixture::default().txt("key._domainkey.mail.example.org", &txt);
    let s = DomainHealth {
        selectors: vec!["key".into()],
        ..Default::default()
    };
    let (status, msg) = inspect(&r, ROOT, DKIM, &s).await;
    assert_eq!(status, Warn, "{msg}");
    assert!(msg.contains("1024"))
}

#[test]
fn selector_requires_a_complete_unambiguous_reply() {
    let parse = |rows: &str| selector_answer(&format!(";; status: NOERROR,\n{rows}"), ROOT);
    for rows in [
        "",
        ";; flags: qr tc; QUERY: 1, ANSWER: 0,",
        ";; flags: qr; QUERY: 1, ANSWER: 1,",
        "mail.example.org. 1 IN CNAME x.example.",
        "mail.example.org. 1 IN CNAME x.example.\nx.example. 1 IN CNAME mail.example.org.",
        "mail.example.org. 1 IN CNAME x.example.\nmail.example.org. 2 IN CNAME y.example.\ny.example. 1 IN TXT \"abc\"",
        "mail.example.org. 1 IN CNAME x.example.\nmail.example.org. 1 IN TXT \"abc\"",
        "mail.example.org. 1 IN TXT",
        "mail.example.org. 1 IN TXT \"broken",
        "mail.example.org. 1 IN TXT \"a\" unquoted \"b\"",
        "mail.example.org. 1 IN CNAME -bad.name.",
    ] {
        assert_eq!(parse(rows).unwrap_err().0, Unknown, "{rows}");
    }
    let mut chain = format!("{ROOT} 1 IN CNAME x0.example.\n");
    for i in 0..9 {
        chain.push_str(&format!("x{i}.example. 1 IN CNAME x{}.example.\n", i + 1));
    }
    assert!(parse(&(chain + "x9.example. 1 IN TXT \"abc\"")).is_err());
    assert!(selector_answer(";; status: SERVFAIL,", ROOT).is_err());
    assert!(
        selector_answer(";; status: NXDOMAIN,", ROOT)
            .unwrap()
            .values
            .is_empty()
    );
    assert!(
        parse(";; flags: qr; QUERY: 1, ANSWER: 0,")
            .unwrap()
            .values
            .is_empty()
    );
    assert_eq!(
        parse("mail.example.org. 1 IN TXT \"abc\"").unwrap().path,
        Some(vec![])
    );
}

#[tokio::test]
async fn flattened_txt_does_not_imply_direct_publication() {
    let fixture = Fixture::default().txt(ROOT, "abc");
    assert!(fixture.selector(ROOT).await.unwrap().path.is_none());
}
