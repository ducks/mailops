//! Single-flight diagnostics. No Store, Writer, plan, or credential-bearing responses.
use super::*;
use Status::*;
use mailops_core::health::*;
use std::time::{Duration, Instant};
use tokio::time::timeout;
mod dns;
mod history;
mod sender;
mod service;

#[derive(clap::Args)]
pub struct Options {
    /// Filter by account or provider type. Without a config, probe defaults before import.
    #[arg(long)]
    provider: Option<String>,
    #[arg(long, requires = "provider", conflicts_with = "history")]
    region: Option<String>,
    #[arg(long, requires = "region")]
    profile: Option<String>,
    /// Probe an explicit endpoint before import.
    #[arg(long, requires = "provider")]
    base_url: Option<String>,
    #[arg(long, requires = "provider")]
    api_key_env: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    /// Select a category or stable ID. Repeat to take the union.
    #[arg(long, visible_alias = "category", value_delimiter = ',')]
    check: Vec<String>,
    #[arg(long)]
    list_checks: bool,
    /// Never access the network, credentials or helpers.
    #[arg(long)]
    offline: bool,
    /// Compare with the last run and retain local health transitions.
    #[arg(long, conflicts_with_all=["offline","list_checks","base_url","api_key_env"])]
    history: bool,
    /// POST changes to MAILOPS_WEBHOOK_URL (HTTPS).
    #[arg(long, requires = "history")]
    notify: bool,
    /// Treat warnings as failures.
    #[arg(long)]
    strict: bool,
    /// Include sensitive routing addresses and current DKIM targets.
    #[arg(long)]
    pub(super) details: bool,
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..=300))]
    timeout: Option<u64>,
    #[arg(long,value_parser=["json","human"])]
    output: Option<String>,
}
impl Options {
    pub fn json(&self) -> bool {
        self.output.as_deref() == Some("json")
    }
    fn wants(&self, c: Check) -> bool {
        self.check.is_empty() || self.check.iter().any(|s| s == c.id || s == c.category)
    }
    fn load(&self, path: &std::path::Path) -> std::result::Result<(Config, Health), (u8, String)> {
        if let Some(kind) = &self.provider
            && (self.region.is_some()
                || self.base_url.is_some()
                || self.api_key_env.is_some()
                || !path.try_exists().map_err(local)?)
        {
            let (key, _) = defaults(kind).map_err(invalid)?;
            let account = Account {
                region: self.region.clone(),
                profile: self.profile.clone(),
                kind: kind.clone(),
                api_key_env: self.api_key_env.clone().unwrap_or_else(|| key.into()),
                base_url: self.base_url.clone(),
            };
            let c = Config {
                version: 1,
                providers: Map::from([(kind.clone(), account)]),
                domains: Map::new(),
                mailboxes: Map::new(),
                senders: Map::new(),
                identities: Map::new(),
            };
            return Ok((c, Health::default()));
        }
        let files = config::Files::load(path)?;
        Ok((files.resolved().map_err(invalid)?, files.health()))
    }
}

async fn inventory(a: &Account, limit: Duration) -> (Status, &'static str, Option<Snapshot>) {
    let probe = async {
        let provider = mailops_provider::diagnostic_client(a)
            .await
            .map_err(|_| "credential".to_string())?;
        provider.discover(&Map::new()).await
    };
    match timeout(limit, probe).await {
        Ok(Ok(s)) => (Pass, "inventory readable", Some(s)),
        Ok(Err(e))
            if e == "credential"
                || e.contains("AWS credentials")
                || e.contains("AWS session expired")
                || e.contains("AWS profile") =>
        {
            (Fail, "check credential source or client settings", None)
        }
        Ok(Err(e))
            if e.contains("authentication or permission denied")
                || matches!(
                    e.as_str(),
                    "provider authentication or permission denied"
                        | "provider HTTP error 401"
                        | "provider HTTP error 403"
                ) =>
        {
            (Fail, "access denied, check token and permissions", None)
        }
        Ok(Err(e)) if e.contains("429") => (Unknown, "rate limited, wait before retrying", None),
        Err(_) => (Unknown, "inventory timed out", None),
        _ => (
            Unknown,
            "inventory unavailable, check connectivity, endpoint and API compatibility",
            None,
        ),
    }
}
pub async fn run(path: &std::path::Path, opt: &Options) -> Outcome {
    run_with_roots(path, opt, service::public_roots).await
}

async fn run_with_roots(
    path: &std::path::Path,
    opt: &Options,
    roots: fn() -> tokio_rustls::rustls::RootCertStore,
) -> Outcome {
    if opt
        .check
        .iter()
        .any(|v| !CHECKS.iter().any(|c| v == c.category || v == c.id))
    {
        return Err(invalid(
            "unknown diagnostic, see doctor --list-checks".into(),
        ));
    }
    let selected: Vec<_> = CHECKS.iter().copied().filter(|c| opt.wants(*c)).collect();
    if opt.list_checks {
        return Ok(json!({"checks":selected}));
    }
    if opt.history && !path.try_exists().map_err(local)? {
        return Err(invalid(
            "health history requires a configuration file".into(),
        ));
    }
    let (config, health) = opt.load(path)?;
    config.validate(resolve).map_err(invalid)?;
    let limit = Duration::from_secs(opt.timeout.or(health.timeout_seconds).unwrap_or(30));
    let mut domains: std::collections::BTreeSet<(String, String)> = config
        .domains
        .iter()
        .map(|(name, z)| (name.clone(), z.provider.clone()))
        .collect();
    for (name, s) in &health.domains {
        if let Some(a) = &s.account {
            domains.insert((name.clone(), a.clone()));
        }
    }
    for (account, senders) in &config.senders {
        domains.extend(
            senders
                .iter()
                .map(|s| (s.subject.domain().to_owned(), account.clone())),
        );
    }
    let sender_checks = selected.iter().any(|c| c.category == "sender");
    let mut accounts = Map::new();
    let mut snapshots = Map::new();
    let mut transactional = std::collections::BTreeSet::new();
    let mut results = vec![];
    let mut api_error = false;
    let routing = selected.iter().any(|c| c.category == "routing");
    let mut graph = routing::Graph::default();
    if let Some(filter) = &opt.provider
        && config
            .providers
            .get(filter)
            .is_some_and(|a| a.kind != *filter)
        && config.providers.values().any(|a| a.kind == *filter)
    {
        return Err(invalid("ambiguous provider and account label".into()));
    }
    let history = opt
        .history
        .then(|| history::Session::open(path, opt, &selected))
        .transpose()?;
    let mut selectors = history::dkim::Inventory::new();
    for (name, a) in &config.providers {
        if opt
            .provider
            .as_ref()
            .is_some_and(|p| p != name && p != &a.kind)
            || opt.domain.as_ref().is_some_and(|d| {
                !domains.contains(&(d.clone(), name.clone()))
                    && !(sender_checks
                        && !opt.offline
                        && resolve(a).is_ok_and(|c| c.senders.is_some())
                        && !config.senders.contains_key(name))
            })
        {
            continue;
        }
        let start = Instant::now();
        let caps = resolve(a).map_err(invalid)?;
        let needed = opt.wants(API)
            || (sender_checks && caps.senders.is_some())
            || (selected
                .iter()
                .any(|c| c.category == "routing" && routing::supported(*c, caps))
                && config.domains.iter().any(|(d, z)| {
                    z.provider == *name && opt.domain.as_ref().is_none_or(|filter| filter == d)
                }));
        let (status, reason, data) = if opt.offline {
            (Skip, "offline", None)
        } else if needed {
            inventory(a, limit).await
        } else {
            (Skip, "not requested", None)
        };
        let key = if a.api_key_env.is_empty() {
            defaults(&a.kind).map_err(invalid)?.0
        } else {
            &a.api_key_env
        };
        let mut info = json!({"provider":a.kind,"credential_variable":(!key.is_empty()).then_some(key),"status":reason});
        if let Some(region) = &a.region {
            info["region"] = json!(region);
        }
        accounts.insert(name.clone(), info);
        if caps.senders.is_some() {
            transactional.insert(name);
            if let Some(s) = &data {
                domains.extend(
                    s.senders
                        .iter()
                        .map(|v| (v.subject.domain().to_owned(), name.clone())),
                );
            }
            if sender_checks {
                sender::Inspection {
                    name,
                    config: &config,
                    opt,
                    snapshot: data.as_ref(),
                    limit,
                    health: &health,
                }
                .run(&mut results)
                .await;
            }
        } else if !opt.check.is_empty() {
            for check in selected.iter().filter(|c| c.category == "sender") {
                results.push(check.finding(
                    name,
                    None,
                    start,
                    Skip,
                    "Provider lacks sender inspection",
                ));
            }
        }
        if opt.wants(API) {
            results.push(API.finding(name, None, start, status, reason))
        }
        if opt.wants(EXPIRY) {
            let started = Instant::now();
            let (state, evidence) = match health.api_expires_at.get(name) {
                None => (Skip, "Credential expiration metadata unavailable".into()),
                Some(&expiry) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let remaining = expiry.saturating_sub(now);
                    (
                        if remaining == 0 {
                            Fail
                        } else if remaining < 7 * 86400 {
                            Warn
                        } else {
                            Pass
                        },
                        format!("Declared API expiry in {} full days", remaining / 86400),
                    )
                }
            };
            results.push(EXPIRY.finding(name, None, started, state, evidence));
        }
        api_error |= matches!(status, Fail | Unknown);
        if let Some(s) = data {
            snapshots.insert(name.clone(), s);
        }
    }
    if accounts.is_empty() {
        return Err(invalid("no matching account or domain".into()));
    }
    if routing {
        for (account, s) in &snapshots {
            graph.add_inventory(&config, account, s);
        }
        for (d, z) in &config.domains {
            let s = snapshots.get(&z.provider);
            if opt.offline || s.is_some() {
                graph.add(
                    &config,
                    d,
                    s,
                    resolve(&config.providers[&z.provider]).map_err(invalid)?,
                );
            }
        }
    }
    for (d, name) in &domains {
        if !accounts.contains_key(name) || opt.domain.as_ref().is_some_and(|f| f != d) {
            continue;
        }
        let mut settings = health.settings(d);
        let snapshot = snapshots.get(name);
        let caps = resolve(&config.providers[name]).map_err(invalid)?;
        let outbound = caps.senders.is_some() && !config.domains.contains_key(d);
        let service_account = health
            .domains
            .get(d)
            .and_then(|h| h.account.as_ref())
            .or_else(|| config.domains.get(d).map(|z| &z.provider));
        if caps.senders.is_some() && service_account != Some(name) {
            settings.imap = None;
            settings.smtp = None;
        }
        let configured = !settings.selectors.is_empty();
        if let Some(declared) = config.senders.get(name).and_then(|v| {
            v.iter()
                .find(|i| i.subject.is_domain() && i.subject.domain() == d)
        }) && let Some(keys) = &declared.dkim_selectors
        {
            settings.selectors.extend(keys.iter().cloned());
            settings.selectors.sort();
            settings.selectors.dedup();
        }
        if let Some(item) = snapshot.and_then(|s| {
            s.senders
                .iter()
                .find(|i| i.subject.is_domain() && i.subject.name() == d)
        }) && let Some(keys) = &item.dkim
        {
            settings.selectors.extend(keys.selectors.iter().cloned());
            settings.selectors.sort();
            settings.selectors.dedup();
        }
        if routing {
            if !config.domains.get(d).is_some_and(|z| z.provider == *name) {
                for c in selected.iter().filter(|c| c.category == "routing") {
                    results.push(c.finding(
                        name,
                        Some(d),
                        Instant::now(),
                        Skip,
                        "No routing declaration for this health-only domain",
                    ))
                }
            } else if opt.offline || snapshot.is_some() {
                results.extend(
                    graph
                        .inspect(routing::Context {
                            config: &config,
                            domain: d,
                            policy: &settings.policy,
                            details: opt.details,
                            snapshot,
                            caps,
                        })
                        .into_iter()
                        .filter(|f| opt.wants(f.check)),
                );
            } else {
                for check in selected.iter().filter(|c| c.category == "routing") {
                    let (status, evidence) = if routing::supported(*check, caps) {
                        (Unknown, "Inventory unavailable")
                    } else {
                        (Skip, "Provider lacks this capability")
                    };
                    results.push(check.finding(name, Some(d), Instant::now(), status, evidence));
                }
            }
        }
        for check in selected.iter().filter(|c| c.category == "dns") {
            let start = Instant::now();
            let p = &settings.policy;
            let enabled = !opt.check.is_empty()
                || p.dns.unwrap_or(
                    p.require_spf == Some(true)
                        || p.require_dmarc == Some(true)
                        || p.require_dkim == Some(true)
                        || configured
                        || !settings.expected_mx.is_empty(),
                );
            let mut fingerprint = None;
            let mut samples = Map::new();
            let (status, evidence) =
                if outbound && check.id == MX.id && settings.expected_mx.is_empty() {
                    (Skip, "Outbound-only domain, no inbound MX expected".into())
                } else if !enabled || opt.offline {
                    (Skip, "DNS disabled or offline".into())
                } else {
                    let resolver = dns::Observed::new(&dns::Dig, *check, opt.history);
                    let verdict = timeout(
                        limit,
                        dns::inspect(&resolver, d, *check, &settings, &mut samples),
                    )
                    .await
                    .unwrap_or((Unknown, "DNS check timed out".into()));
                    if !matches!(verdict.0, Unknown | Skip) {
                        fingerprint = resolver.fingerprint();
                    }
                    verdict
                };
            let mut finding = check.finding(name, Some(d), start, status, evidence);
            finding.fingerprint = fingerprint;
            if check.id == DKIM.id && enabled && !opt.offline {
                finding.inventory_unavailable = caps.senders.is_some()
                    && (sender_checks || opt.wants(API))
                    && snapshot.is_none();
                if finding.inventory_unavailable {
                    finding.fingerprint = None;
                }
                selectors.insert((name.clone(), d.clone()), samples);
            }
            results.push(finding);
        }
        for (service, tls, auth) in [
            (&settings.imap, IMAP_TLS, IMAP_AUTH),
            (&settings.smtp, SMTP_TLS, SMTP_AUTH),
        ] {
            if opt.wants(tls) || opt.wants(auth) {
                let start = Instant::now();
                let (connection, login) = service::inspect(
                    service
                        .as_ref()
                        .filter(|s| !opt.offline && (opt.wants(tls) || s.authenticate)),
                    tls.id == IMAP_TLS.id,
                    opt.wants(auth),
                    limit,
                    roots,
                )
                .await;
                for (check, (status, evidence)) in [(tls, connection), (auth, login)] {
                    if opt.wants(check) {
                        results.push(check.finding(name, Some(d), start, status, evidence))
                    }
                }
            }
        }
    }
    for account in accounts.keys() {
        if !domains.iter().any(|(_, a)| a == account) {
            for check in &selected {
                if check.category != "sender" && !matches!(check.id, "auth.api" | "auth.expiry") {
                    results.push(check.finding(
                        account,
                        None,
                        Instant::now(),
                        Skip,
                        "No applicable declared domain or provider capability",
                    ));
                }
            }
        }
    }
    for result in &mut results {
        let a = &config.providers[&result.account];
        if transactional.contains(&result.account) {
            result.region = a.region.clone();
            result.provider = Some(a.kind.clone());
        }
    }
    let count = |s| results.iter().filter(|f| f.status == s).count();
    let code = if api_error {
        3
    } else if count(Fail) > 0 || opt.strict && count(Warn) > 0 {
        5
    } else if count(Unknown) > 0 {
        3
    } else {
        0
    };
    let mut report = json!({"configuration":"valid","ok":code==0,"exit_code":code,"accounts":accounts,"writes":"not tested","results":results,
        "summary":{"pass":count(Pass),"warn":count(Warn),"fail":count(Fail),"skip":count(Skip),"unknown":count(Unknown)}});
    for (finding, item) in results
        .iter()
        .zip(report["results"].as_array_mut().unwrap())
    {
        if let Some(samples) = history::dkim::samples_for(&selectors, finding) {
            for (selector, sample) in samples {
                let mut state = json!({"validation":sample.validation});
                if opt.details
                    && let Some(target) = &sample.target
                {
                    state["target"] = json!(target);
                }
                item["selectors"][selector] = state;
            }
        }
    }
    if let Some(session) = history {
        session
            .finish(&results, &selectors, limit, &mut report)
            .await?;
    }
    Ok(report)
}
pub fn print(v: &Value, details: bool) {
    if let Some(items) = v["checks"].as_array() {
        for c in items {
            println!(
                "{:<22} {}",
                c["id"].as_str().unwrap(),
                c["description"].as_str().unwrap()
            )
        }
        return;
    }
    let mut last = None;
    for item in v["results"].as_array().unwrap() {
        let key = (&item["account"], &item["domain"]);
        if last != Some(key) {
            println!(
                "{} {}",
                key.0.as_str().unwrap(),
                key.1.as_str().unwrap_or("")
            );
            last = Some(key);
        }
        let status = item["status"].as_str().unwrap();
        println!(
            "  {:7} {:20} {}",
            status.to_uppercase(),
            item["id"].as_str().unwrap(),
            item["evidence"].as_str().unwrap().escape_debug()
        );
        if details && let Some(samples) = item["selectors"].as_object() {
            for (sel, sample) in samples {
                if sample["validation"] == "unknown" {
                    println!("          {sel} lookup inconclusive");
                } else if let Some(target) = sample["target"].as_str() {
                    println!("          {sel} resolves to {target}");
                }
            }
        }
        if matches!(status, "warn" | "fail" | "unknown") {
            println!("          {}", item["remediation"].as_str().unwrap())
        }
    }
    if let Some(events) = v["history"]["events"].as_array() {
        for e in events {
            println!(
                "  CHANGE {} {} {}  {} -> {}{}",
                e["account"].as_str().unwrap().escape_debug(),
                e["domain"].as_str().unwrap_or(""),
                e["id"].as_str().unwrap(),
                e["previous"].as_str().unwrap_or("initial"),
                e["status"].as_str().unwrap(),
                if e["dns_changed"] == true {
                    " (DNS records changed)"
                } else if e["sender_changed"] == true {
                    " (sender settings changed)"
                } else {
                    ""
                }
            );
            if details {
                print_selector_changes(e);
            }
        }
    }
    if let Some(status) = v["notification"].as_str() {
        println!("Webhook {status}");
    }
    let s = &v["summary"];
    println!(
        "{} passed, {} warnings, {} failed, {} skipped, {} unknown",
        s["pass"], s["warn"], s["fail"], s["skip"], s["unknown"]
    );
}

fn print_selector_changes(e: &Value) {
    if e["selector_set_changed"] == true {
        println!("          selector set changed");
    }
    if e["resolved_data_changed"] == true {
        println!("          resolved data changed since legacy baseline");
    }
    if let Some(changes) = e["selectors"].as_object() {
        for (sel, change) in changes {
            let mut parts: Vec<_> = change["changes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| match v.as_str().unwrap() {
                    "key_changed" => "public key changed".to_owned(),
                    change => change.replace('_', " "),
                })
                .collect();
            for (field, label) in [("delegation", "delegation"), ("key", "public key")] {
                if change[field] == "unchanged" {
                    parts.push(format!("{label} unchanged"));
                }
            }
            println!("          {sel}  {}", parts.join(" · "));
        }
    }
}

// Only the test executable can trust the disposable Mailpit certificate.
#[cfg(test)]
#[tokio::test]
#[ignore = "run with make e2e"]
async fn local_mail_probe() {
    use tokio_rustls::rustls::{
        RootCertStore,
        pki_types::{CertificateDer, pem::PemObject},
    };
    fn fixture_roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file("smtp.pem").unwrap())
            .unwrap();
        roots
    }
    assert_eq!(std::env::var("MAILOPS_E2E").as_deref(), Ok("mailpit"));
    let cli = Cli::parse_from([
        "mailops",
        "doctor",
        "--check",
        "dns.dkim,tls.smtp,auth.smtp",
        "--history",
        "--timeout",
        "4",
    ]);
    let Command::Doctor(options) = cli.command else {
        unreachable!()
    };
    let report = run_with_roots(&cli.config, &options, fixture_roots)
        .await
        .unwrap();
    fs::write("report.json", serde_json::to_vec(&report).unwrap()).unwrap();
}
