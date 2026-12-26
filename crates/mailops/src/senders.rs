//! Sender inspection does not open the management store.
use super::*;
use mailops_core::sender::{address, normalize};
use std::path::Path;

#[derive(Subcommand)]
pub enum Senders {
    /// Inspect configured senders or a standalone provider before import.
    List(Selection),
    /// Inspect one exact domain or sender signature.
    Show {
        subject: String,
        #[command(flatten)]
        selection: Selection,
    },
}
#[derive(clap::Args)]
pub struct Selection {
    /// Account label or provider type.
    #[arg(long)]
    provider: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long, requires = "provider")]
    region: Option<String>,
    #[arg(long, requires = "provider")]
    profile: Option<String>,
    #[arg(long, requires = "provider")]
    api_key_env: Option<String>,
}
fn account(
    kind: &str,
    region: Option<String>,
    profile: Option<String>,
    env: Option<String>,
    base_url: Option<String>,
) -> Result<Account> {
    let key = defaults(kind)?.0;
    Ok(Account {
        kind: kind.into(),
        region,
        profile,
        base_url,
        api_key_env: env.unwrap_or_else(|| key.into()),
    })
}
fn empty(name: &str, a: Account) -> Config {
    Config {
        providers: Map::from([(name.into(), a)]),
        version: 1,
        senders: Map::new(),
        identities: Map::new(),
        mailboxes: Map::new(),
        domains: Map::new(),
    }
}
fn subject(s: &str) -> Result<String> {
    if s.contains('@') {
        address(s)
    } else {
        normalize(s)
    }
}
impl Senders {
    pub async fn run(&self, path: &Path) -> Outcome {
        let (s, target) = match self {
            Self::List(s) => (s, None),
            Self::Show {
                subject: v,
                selection: s,
            } => (s, Some(subject(v).map_err(invalid)?)),
        };
        let domain = s
            .domain
            .as_deref()
            .map(normalize)
            .transpose()
            .map_err(invalid)?;
        let config = if let Some(kind) = &s.provider
            && (!path.try_exists().map_err(local)?
                || s.region.is_some()
                || s.profile.is_some()
                || s.api_key_env.is_some())
        {
            empty(
                kind,
                account(
                    kind,
                    s.region.clone(),
                    s.profile.clone(),
                    s.api_key_env.clone(),
                    None,
                )
                .map_err(invalid)?,
            )
        } else {
            config::Files::load(path)?.resolved().map_err(invalid)?
        };
        config.validate(resolve).map_err(invalid)?;
        let mut accounts = Map::new();
        for (name, a) in &config.providers {
            if let Some(filter) = &s.provider
                && filter != name
                && (filter != &a.kind || config.providers.contains_key(filter))
            {
                continue;
            }
            let Some(c) = resolve(a).map_err(invalid)?.senders else {
                continue;
            };
            let inventory = client(a)
                .map_err(remote)?
                .observe()
                .await
                .map_err(|e| remote(format!("{name}: {e}")))?;
            let senders: Vec<_> = inventory
                .senders
                .iter()
                .filter(|v| {
                    domain.as_ref().is_none_or(|d| d == v.subject.domain())
                        && target.as_ref().is_none_or(|t| t == v.subject.name())
                })
                .collect();
            accounts.insert(name.clone(),json!({"provider":a.kind,"name":c.name,"region":a.region,"evidence":"provider","dns":"not_checked","senders":senders}));
        }
        if accounts.is_empty() {
            return Err(invalid("no matching sender provider".into()));
        }
        if target.is_some() && accounts.values().all(|a| a["senders"] == json!([])) {
            return Err(invalid("sender not found".into()));
        }
        Ok(json!(accounts))
    }
    pub fn print(&self, v: &Value) {
        for (name, a) in v.as_object().unwrap() {
            println!(
                "{name}  {} {}  (provider evidence, DNS not checked)",
                a["name"].as_str().unwrap(),
                a["region"].as_str().unwrap_or("")
            );
            for item in a["senders"].as_array().unwrap() {
                let key = item["domain"]
                    .as_str()
                    .or(item["address"].as_str())
                    .unwrap();
                let verification = item["verification"].as_str().unwrap();
                let status = if verification == "unsupported" {
                    format!(
                        "DKIM {}",
                        item["dkim"]["status"].as_str().unwrap_or("unknown")
                    )
                } else {
                    verification.to_string()
                };
                println!(
                    "  {:7} {:35} {}",
                    item["kind"].as_str().unwrap(),
                    key,
                    status
                );
                if matches!(self, Self::Show { .. }) {
                    human(item, 4);
                }
            }
        }
    }
}

#[derive(clap::Args)]
pub struct Import {
    #[arg(long)]
    provider: String,
    #[arg(long)]
    base_url: Option<String>,
    #[arg(long)]
    api_key_env: Option<String>,
    #[arg(long)]
    domain: Vec<String>,
    #[arg(long, visible_alias = "address")]
    alias: Vec<String>,
    #[arg(long)]
    region: Option<String>,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    account: Option<String>,
    /// Add or refresh selected sender assertions in an existing root.
    #[arg(long)]
    merge: bool,
}
impl Import {
    pub async fn run(&self, path: &Path) -> Outcome {
        let files = if self.merge {
            Some(config::Files::load(path)?)
        } else {
            if path.try_exists().map_err(local)? {
                return Err(local("configuration already exists"));
            }
            None
        };
        let name = self.account.as_ref().unwrap_or(&self.provider);
        let prior = files
            .as_ref()
            .map(|f| f.resolved())
            .transpose()
            .map_err(invalid)?;
        let a = if let Some(existing) = prior.as_ref().and_then(|c| c.providers.get(name)) {
            if existing.kind != self.provider
                || self
                    .region
                    .as_ref()
                    .is_some_and(|r| Some(r) != existing.region.as_ref())
                || self
                    .profile
                    .as_ref()
                    .is_some_and(|p| Some(p) != existing.profile.as_ref())
                || self
                    .api_key_env
                    .as_ref()
                    .is_some_and(|v| v != &existing.api_key_env)
                || self.base_url.is_some()
            {
                return Err(invalid(
                    "cannot rebind an existing account during import".into(),
                ));
            }
            existing.clone()
        } else {
            account(
                &self.provider,
                self.region.clone(),
                self.profile.clone(),
                self.api_key_env.clone(),
                self.base_url.clone(),
            )
            .map_err(invalid)?
        };
        if let Some(c) = prior {
            c.validate(resolve).map_err(invalid)?
        }
        empty(name, a.clone()).validate(resolve).map_err(invalid)?;
        let caps = resolve(&a).map_err(invalid)?;
        if self.merge && caps.senders.is_none() {
            return Err(invalid("--merge supports sender imports only".into()));
        }
        let (domains, addresses) = if caps.senders.is_some() {
            (
                self.domain
                    .iter()
                    .map(|s| normalize(s))
                    .collect::<Result<Vec<_>>>()
                    .map_err(invalid)?,
                self.alias
                    .iter()
                    .map(|s| address(s))
                    .collect::<Result<Vec<_>>>()
                    .map_err(invalid)?,
            )
        } else {
            (self.domain.clone(), self.alias.clone())
        };
        let s = client(&a)
            .map_err(remote)?
            .discover(&Map::new())
            .await
            .map_err(|e| remote(format!("{name}: {e}")))?;
        let (c, mut warnings) =
            mailops_core::import(name, a, caps, &s, &domains, &addresses).map_err(invalid)?;
        let warning = defaults(&self.provider).map_err(invalid)?.1;
        if !warning.is_empty() {
            warnings.push(warning.into())
        }
        c.validate(resolve).map_err(invalid)?;
        let report = json!({"imported_senders":c.senders.values().map(Vec::len).sum::<usize>(),"imported_identities":c.identities.values().map(Vec::len).sum::<usize>(),"imported_aliases":c.domains.values().map(|d|d.aliases.len()).sum::<usize>(),"warnings":warnings,"managed":0});
        if let Some(files) = files {
            files.merge_senders(c)?
        } else {
            let output = c.render().map_err(invalid)?;
            if Config::parse(&output).map_err(invalid)? != c {
                return Err(local("lossy import"));
            }
            save(path, output.as_bytes(), false).map_err(local)?;
        }
        Ok(report)
    }
}
