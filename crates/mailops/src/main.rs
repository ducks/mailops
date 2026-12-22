mod activity;
mod apply;
mod audit;
mod completions;
mod demo;
mod dns;
mod doctor;
mod storage;
use clap::{Parser, Subcommand};
use mailops_core::provider::{Map, Provider, Result, Snapshot};
use mailops_core::{Account, Config};
use mailops_provider::{client, defaults, providers, resolve};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::ExitCode};
use storage::{Store, save};

#[derive(Parser)]
#[command(name = "mailops", version, about = "Email as Code")]
struct Cli {
    #[arg(long, global = true, default_value = "mailops.toml")]
    config: PathBuf,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Audit all visible resources without changing providers or local state.
    Audit {
        /// Include addresses in human output. JSON always includes details.
        #[arg(long)]
        details: bool,
        /// Also read retained activity where supported (extra requests).
        #[arg(long,value_parser=clap::value_parser!(u32).range(1..))]
        activity_days: Option<u32>,
    },
    /// Validate settings and check inventory access for every account.
    Doctor {
        /// Check one provider before import, without reading a configuration file.
        #[arg(long)]
        provider: Option<String>,
        #[arg(long, requires = "provider")]
        base_url: Option<String>,
        #[arg(long, requires = "provider")]
        api_key_env: Option<String>,
        /// Skip credentials, helpers and network requests.
        #[arg(long)]
        offline: bool,
    },
    /// Rehearse import, ownership, plan, apply and drift in memory.
    Demo,
    /// Print a completion script for a shell.
    Completions {
        shell: completions::Target,
    },
    Init,
    Validate,
    Providers,
    Dns {
        #[command(subcommand)]
        command: dns::Dns,
    },
    /// Normalize TOML. Removes comments.
    Fmt {
        #[arg(long)]
        check: bool,
    },
    /// Discover resources without managing them.
    Import {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        api_key_env: Option<String>,
        #[arg(long)]
        domain: Vec<String>,
        #[arg(long)]
        alias: Vec<String>,
    },
    /// Track an existing alias or custom domain by its provider ID.
    #[command(alias = "adopt")]
    Manage {
        /// Full alias address or custom domain name.
        resource: String,
    },
    /// Release a local binding offline. Keep the remote resource and TOML intact.
    Unmanage {
        /// Full alias address or custom domain name. Domains do not include aliases.
        resource: String,
    },
    Plan {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Status,
    /// Copy or recover private ownership and journal data offline.
    State {
        #[command(subcommand)]
        command: storage::StateCommand,
    },
    Drift,
    /// Apply only the reviewed file, after re-reading the provider.
    Apply {
        plan: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    /// Acknowledge an uncertain write after independently checking the provider.
    Recover {
        resource: String,
        #[arg(long)]
        acknowledge: bool,
    },
    Identities {
        #[command(subcommand)]
        command: List,
    },
    Aliases {
        #[command(subcommand)]
        command: AliasCommand,
    },
    Mailboxes {
        #[command(subcommand)]
        command: List,
    },
    Domains {
        #[command(subcommand)]
        command: List,
    },
}
#[derive(Subcommand)]
enum AliasCommand {
    List {
        /// Compare retained activity only. Older use may be unknown.
        #[arg(long)]
        least_recent: bool,
        /// Number of results per group (default 1).
        #[arg(long, requires = "least_recent")]
        limit: Option<std::num::NonZeroUsize>,
    },
}
#[derive(Subcommand)]
enum List {
    List,
}
enum Inspection<'a> {
    Full,
    Drift,
    Review(Option<&'a mailops_core::Plan>),
}
async fn inspect(
    c: &Config,
    managed: &mailops_core::Managed,
    mode: Inspection<'_>,
) -> Result<Map<Snapshot>> {
    let mut out = Map::new();
    for (name, a) in &c.providers {
        let provider = client(a)?;
        let ids = managed
            .iter()
            .filter(|(key, owner)| key.contains('@') && &owner.account == name)
            .map(|(key, owner)| (key.clone(), owner.id.clone()))
            .collect();
        let snapshot = match mode {
            Inspection::Full => provider.observe().await?,
            Inspection::Drift => provider.discover(&ids).await?,
            // Previously saved plans bind all provider IDs. Re-read those IDs
            // in full. Only local state supplies IDs for targeted requests.
            Inspection::Review(Some(plan))
                if plan
                    .observed
                    .get(name)
                    .is_some_and(|s| s.aliases.values().all(|a| !a.id.is_empty())) =>
            {
                provider.observe().await?
            }
            Inspection::Review(_) => {
                let declared = c
                    .domains
                    .values()
                    .filter(|d| &d.provider == name)
                    .map(|d| d.aliases.len())
                    .sum();
                provider.review(&ids, declared).await?
            }
        };
        out.insert(name.clone(), snapshot);
    }
    Ok(out)
}
type Outcome = std::result::Result<Value, (u8, String)>;
fn invalid(e: String) -> (u8, String) {
    (2, e)
}
fn remote(e: String) -> (u8, String) {
    (3, e)
}
fn local(e: impl std::fmt::Display) -> (u8, String) {
    (1, e.to_string())
}
async fn run(cli: &Cli) -> Outcome {
    if let Command::Doctor {
        provider: Some(provider),
        base_url,
        api_key_env,
        ..
    }
    | Command::Import {
        provider,
        base_url,
        api_key_env,
        ..
    } = &cli.command
    {
        if matches!(cli.command, Command::Import { .. })
            && cli.config.try_exists().map_err(local)?
        {
            return Err(local("configuration already exists"));
        }
        let (env, warning) = defaults(provider).map_err(invalid)?;
        let a = Account {
            kind: provider.clone(),
            api_key_env: api_key_env.clone().unwrap_or_else(|| env.into()),
            base_url: base_url.clone(),
        };
        let empty = Config {
            identities: Map::new(),
            version: 1,
            providers: Map::from([(provider.clone(), a.clone())]),
            mailboxes: Map::new(),
            domains: Map::new(),
        };
        empty.validate(resolve).map_err(invalid)?;
        if let Command::Doctor { offline, .. } = cli.command {
            return Ok(doctor::run(&empty, offline).await);
        }
        let Command::Import { alias, domain, .. } = &cli.command else {
            unreachable!()
        };
        let caps = resolve(&a).map_err(invalid)?;
        let s = client(&a)
            .map_err(remote)?
            .discover(&Map::new())
            .await
            .map_err(remote)?;
        let (c, mut warnings) =
            mailops_core::import(provider, a, caps, &s, domain, alias).map_err(invalid)?;
        if !warning.is_empty() {
            warnings.push(warning.into())
        }
        c.validate(resolve).map_err(invalid)?;
        save(&cli.config, c.render().map_err(invalid)?.as_bytes(), false).map_err(local)?;
        return Ok(
            json!({"imported_identities":c.identities.values().map(Vec::len).sum::<usize>(),"imported_aliases":c.domains.values().map(|d|d.aliases.len()).sum::<usize>(),"warnings":warnings,"managed":0}),
        );
    }
    match &cli.command {
        Command::Demo => return demo::run().await.map_err(local),
        Command::Dns { command } => return dns::run(command),
        Command::Providers => return Ok(json!(providers())),
        Command::Init => {
            save(&cli.config,b"version = 1\n\n[providers.simplelogin]\ntype = \"simplelogin\"\napi_key_env = \"SIMPLELOGIN_API_KEY\"\n",false).map_err(local)?;
            return Ok(json!("configuration created"));
        }
        _ => {}
    }
    let config =
        Config::parse(&fs::read_to_string(&cli.config).map_err(local)?).map_err(invalid)?;
    config.validate(resolve).map_err(invalid)?;
    if let Command::State { command } = &cli.command {
        return storage::transfer(&cli.config, &config, command).map_err(local);
    }
    if let Command::Doctor { offline, .. } = cli.command {
        return Ok(doctor::run(&config, offline).await);
    }
    if let Command::Audit { activity_days, .. } = cli.command {
        return audit::run(&config, activity_days).await;
    }
    if let Command::Aliases {
        command: AliasCommand::List {
            least_recent: true,
            limit,
        },
    } = &cli.command
    {
        return activity::lookup(&config, limit.map_or(1, |n| n.get())).await;
    }
    if matches!(cli.command, Command::Validate) {
        return Ok(json!("configuration valid"));
    }
    if let Command::Fmt { check } = cli.command {
        let data = config.render().map_err(invalid)?;
        if check {
            if data != fs::read_to_string(&cli.config).map_err(local)? {
                return Err(invalid("configuration needs formatting".into()));
            }
        } else {
            save(&cli.config, data.as_bytes(), true).map_err(local)?
        }
        return Ok(json!("configuration formatted"));
    }
    if matches!(
        cli.command,
        Command::Apply { .. }
            | Command::Recover { .. }
            | Command::Plan { .. }
            | Command::Status
            | Command::Drift
            | Command::Manage { .. }
            | Command::Unmanage { .. }
    ) {
        let mut store = Store::open(&cli.config).map_err(local)?;
        match &cli.command {
            Command::Manage { resource } => {
                store.check_ownership_change(resource).map_err(local)?;
                let name = mailops_core::resource_account(&config, resource).map_err(invalid)?;
                let id = client(&config.providers[name])
                    .map_err(remote)?
                    .lookup_id(resource)
                    .await
                    .map_err(remote)?;
                let owner = mailops_core::owner(&config, resource, id).map_err(invalid)?;
                let changed = store.manage(resource, owner).map_err(local)?;
                return Ok(json!({"managed":resource,"changed":changed}));
            }
            Command::Unmanage { resource } => {
                store.check_ownership_change(resource).map_err(local)?;
                // A removed declaration may still have a binding to release.
                if !store.state.managed.contains_key(resource) {
                    mailops_core::resource_account(&config, resource).map_err(invalid)?;
                }
                let changed = store.unmanage(resource).map_err(local)?;
                return Ok(json!({"unmanaged":resource,"changed":changed}));
            }
            _ => {}
        }
        let reviewed: Option<mailops_core::Plan> =
            if let Command::Apply { plan, yes } = &cli.command {
                if !yes {
                    return Err(local("review the plan and pass --yes to approve"));
                }
                if store.state.journal.iter().any(|e| e.status == "uncertain") {
                    return Err(local("inspect journal and run recover before applying"));
                }
                Some(
                    serde_json::from_slice(&fs::read(plan).map_err(local)?)
                        .map_err(|_| invalid("invalid saved plan".into()))?,
                )
            } else {
                None
            };
        if let Some(plan) = &reviewed
            && plan.ownership_revision != store.state.ownership_revision
        {
            return Err(invalid(
                "stale plan: ownership changed, review a fresh plan".into(),
            ));
        }
        let mode = if matches!(cli.command, Command::Drift) {
            Inspection::Drift
        } else {
            Inspection::Review(reviewed.as_ref())
        };
        let snapshots = inspect(&config, &store.state.managed, mode)
            .await
            .map_err(remote)?;
        let mut p = mailops_core::plan(&config, &snapshots, &store.state.managed, resolve)
            .map_err(invalid)?;
        p.journal_revision = store.state.journal.len();
        p.ownership_revision = store.state.ownership_revision;
        if let Some(plan) = reviewed {
            return apply::apply(&mut store, p, &plan).await;
        }
        if let Command::Recover {
            resource,
            acknowledge,
        } = &cli.command
        {
            if !acknowledge {
                return Err(local("verify remote inventory, then pass --acknowledge"));
            }
            let e = store
                .state
                .journal
                .iter_mut()
                .find(|e| e.status == "uncertain" && e.action.resource == *resource)
                .ok_or_else(|| local("no uncertain operation for resource"))?;
            e.status = "acknowledged".into();
            store.flush().map_err(local)?;
            return Ok(json!("acknowledged locally; review a fresh plan"));
        }
        if let Command::Plan { out: Some(path) } = &cli.command {
            save(path, &serde_json::to_vec_pretty(&p).map_err(local)?, false).map_err(local)?;
        }
        let uncertain = store.state.journal.iter().any(|e| e.status == "uncertain");
        let mut result = json!({"uncertain":uncertain,"changes":p.actions.len(),"actions":p.actions,"conflicts":p.conflicts,"unmanaged":p.unmanaged,"managed":p.managed.len(),"drift":p.drift()||uncertain,"deletions":0});
        if matches!(cli.command, Command::Status) {
            result["journal"] = json!(store.state.journal);
        }
        return Ok(result);
    }
    let snapshots = inspect(&config, &Map::new(), Inspection::Full)
        .await
        .map_err(remote)?;
    let mut out = Map::new();
    for (account, s) in snapshots {
        out.insert(
            account,
            match cli.command {
                Command::Identities { .. } => json!(s.identities),
                Command::Aliases { .. } => json!(s.aliases),
                Command::Domains { .. } => json!(s.domains),
                Command::Mailboxes { .. } => json!(s.mailboxes),
                _ => unreachable!(),
            },
        );
    }
    Ok(json!(out))
}
fn human(value: &Value, indent: usize) {
    if indent == 0
        && let Some(changed) = value["changed"].as_bool()
    {
        let resource = value["managed"]
            .as_str()
            .or_else(|| value["unmanaged"].as_str());
        if let Some(resource) = resource {
            let status = match (value["managed"].is_string(), changed) {
                (true, true) => "Now managing",
                (true, false) => "Already managing",
                (false, true) => "Stopped managing",
                (false, false) => "Already unmanaged",
            };
            println!("{status} {}", resource.escape_debug());
            return;
        }
    }

    if indent == 0
        && let Some(actions) = value["actions"].as_array()
    {
        for a in actions {
            let operation = match a["operation"].as_str() {
                Some("create") => "+ Create alias",
                Some("toggle") if a["after"]["enabled"] == true => "~ Enable alias",
                Some("toggle") => "~ Disable alias",
                Some("configure_domain") => "! Change domain routing",
                _ => "~ Update alias",
            };
            println!(
                "{}  {operation} {}",
                a["account"].as_str().unwrap(),
                a["resource"].as_str().unwrap()
            );
            for key in ["catch_all", "mailboxes", "description"] {
                let (old, new) = (&a["before"][key], &a["after"][key]);
                if old != new {
                    println!("    {key}  {old} -> {new}")
                }
            }
        }
        for problem in value["conflicts"].as_array().unwrap() {
            println!("! {problem}")
        }
        if value["uncertain"] == true {
            println!("! Uncertain write. Inspect status before recovery.")
        }
        println!(
            "{} {}, 0 deletions, {} managed, {} unmanaged declarations",
            actions.len(),
            if actions.len() == 1 {
                "change"
            } else {
                "changes"
            },
            value["managed"],
            value["unmanaged"].as_array().unwrap().len()
        );
        if let Some(entries) = value["journal"].as_array() {
            for e in entries {
                println!("  {} {}", e["status"], e["action"])
            }
        }
        return;
    }

    match value {
        Value::Object(map) => {
            for (k, v) in map {
                print!("{:indent$}{} ", "", k.escape_debug());
                if v.is_object() || v.is_array() {
                    println!();
                    human(v, indent + 2)
                } else {
                    println!("{v}")
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                println!("{:indent$}- {item}", "")
            }
        }
        Value::String(s) => println!("{}", s.escape_debug()),
        _ => println!("{value}"),
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time()
        .with_max_level(tracing::Level::WARN)
        .init();
    let cli = Cli::parse();
    if let Command::Completions { shell } = cli.command {
        let script = completions::script(shell);
        if cli.json {
            println!("{}", json!({"script":script}))
        } else {
            print!("{script}")
        }
        return ExitCode::SUCCESS;
    }
    match run(&cli).await {
        Ok(v) => {
            if cli.json {
                println!("{v}")
            } else if matches!(cli.command, Command::Demo) {
                demo::print(&v)
            } else if let Command::Audit { details, .. } = cli.command {
                audit::print(&v, details)
            } else {
                if matches!(
                    cli.command,
                    Command::Aliases {
                        command: AliasCommand::List {
                            least_recent: true,
                            ..
                        }
                    }
                ) {
                    activity::print(&v)
                } else {
                    human(&v, 0)
                }
            }
            if matches!(cli.command, Command::Doctor { .. }) && v["ok"] == false {
                return ExitCode::from(3);
            }
            if matches!(cli.command, Command::Drift | Command::Dns { .. }) && v["drift"] == true {
                ExitCode::from(4)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err((code, msg)) => {
            if cli.json {
                println!("{}", json!({"error":msg,"code":code}))
            } else {
                tracing::error!(code, "{}", msg.escape_debug())
            }
            ExitCode::from(code)
        }
    }
}
