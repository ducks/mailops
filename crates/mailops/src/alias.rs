//! Alias commands only edit declarations. Provider IDs and the journal stay untouched.
use super::*;
use mailops_core::{Route, provider::Support};
use toml_edit::{Array, DocumentMut, Item, Table};

#[derive(clap::Args)]
pub struct Target {
    /// Full lowercase address on a declared domain.
    address: String,
    /// Show the proposed edit without writing any file.
    #[arg(long)]
    dry_run: bool,
}
#[derive(Subcommand)]
pub enum Edit {
    /// Declare a new enabled alias with explicit creation intent.
    Add {
        #[command(flatten)]
        target: Target,
        /// Destination label in the config. Repeat for multiple destinations.
        #[arg(long = "mailbox", required = true)]
        mailboxes: Vec<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Set enabled = true in TOML.
    Enable(Target),
    /// Set enabled = false in TOML.
    Disable(Target),
    /// Set the alias description. Pass an empty string to clear it.
    Describe {
        #[command(flatten)]
        target: Target,
        description: String,
    },
    /// Replace the complete list of mailbox labels in TOML.
    Route {
        #[command(flatten)]
        target: Target,
        #[arg(long = "mailbox", required = true)]
        mailboxes: Vec<String>,
    },
    /// Remove only the declaration. Leave provider resources and ownership intact.
    Remove(Target),
}
impl Edit {
    fn target(&self) -> &Target {
        match self {
            Self::Enable(t) | Self::Disable(t) | Self::Remove(t) => t,
            Self::Add { target, .. }
            | Self::Describe { target, .. }
            | Self::Route { target, .. } => target,
        }
    }
    pub fn run(&self, files: config::Files, mut desired: Config) -> Outcome {
        let Target { address, dry_run } = self.target();
        let (name, domain) = address
            .split_once('@')
            .ok_or_else(|| invalid("expected a full alias address".into()))?;
        let zone = desired
            .domains
            .get_mut(domain)
            .ok_or_else(|| invalid("domain not declared".into()))?;
        let caps = resolve(&desired.providers[&zone.provider]).map_err(invalid)?;
        let support = match self {
            Self::Add { .. } => caps.alias_create,
            Self::Enable(_) | Self::Disable(_) => caps.enabled,
            Self::Describe { .. } => caps.description,
            Self::Route { .. } => caps.routing,
            Self::Remove(_) => Support::Native,
        };
        if support != Support::Native {
            return Err(invalid(
                "provider does not support this alias change".into(),
            ));
        }
        let before = zone.aliases.get(name).cloned();
        if let Self::Add {
            mailboxes,
            description,
            ..
        } = self
        {
            if before.is_some() {
                return Err(invalid("alias already declared".into()));
            }
            zone.aliases.insert(
                name.into(),
                Route {
                    enabled: true,
                    create_if_missing: true,
                    mailboxes: mailboxes.clone(),
                    description: description.clone(),
                },
            );
        } else {
            let route = zone
                .aliases
                .get_mut(name)
                .ok_or_else(|| invalid("alias not declared".into()))?;
            match self {
                Self::Enable(_) => route.enabled = true,
                Self::Disable(_) => route.enabled = false,
                Self::Describe { description, .. } => route.description = Some(description.clone()),
                Self::Route { mailboxes, .. } => {
                    let mut requested = mailboxes.clone();
                    let mut current = route.mailboxes.clone();
                    requested.sort();
                    current.sort();
                    if requested != current {
                        route.mailboxes.clone_from(mailboxes);
                    }
                }
                Self::Remove(_) => {
                    zone.aliases.remove(name);
                }
                Self::Add { .. } => unreachable!(),
            }
        }
        let after = zone.aliases.get(name).cloned();
        desired.validate(resolve).map_err(invalid)?;
        let changed = before != after;
        if changed {
            files.edit_domain(domain, &desired, *dry_run, |text| {
                patch(text, domain, name, before.as_ref(), after.as_ref())
            })?;
        }
        Ok(
            json!({"alias_edit":address,"changed":changed,"dry_run":dry_run,"written":changed&&!*dry_run,"before":before,"after":after}),
        )
    }
}

// Patch only the affected keys in hand-formatted TOML. Preserve field comments.
fn patch(
    text: &str,
    domain: &str,
    name: &str,
    before: Option<&Route>,
    after: Option<&Route>,
) -> Result<String> {
    let mut doc = text
        .parse::<DocumentMut>()
        .map_err(|_| "cannot edit TOML")?;
    let zone = doc
        .get_mut("domains")
        .and_then(|d| d.get_mut(domain))
        .and_then(Item::as_table_like_mut)
        .ok_or("domain changed during edit")?;
    if !zone.contains_key("aliases") {
        let mut table = Table::new();
        table.set_implicit(true);
        zone.insert("aliases", Item::Table(table));
    }
    let aliases = zone
        .get_mut("aliases")
        .and_then(Item::as_table_like_mut)
        .ok_or("expected aliases table")?;
    let Some(route) = after else {
        aliases.remove(name).ok_or("alias changed during edit")?;
        return Ok(doc.to_string());
    };
    if before.is_none() {
        aliases.insert(name, Item::Table(Table::new()));
    }
    let table = aliases
        .get_mut(name)
        .and_then(Item::as_table_like_mut)
        .ok_or("alias changed during edit")?;
    let mut set = |key: &str, mut value: toml_edit::Value| {
        if let Some(old) = table.get_mut(key).and_then(Item::as_value_mut) {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        } else {
            table.insert(key, Item::Value(value));
        }
    };
    if before.is_none() {
        set("create_if_missing", true.into());
    }
    if before.is_none_or(|old| old.mailboxes != route.mailboxes) {
        set(
            "mailboxes",
            route
                .mailboxes
                .iter()
                .map(String::as_str)
                .collect::<Array>()
                .into(),
        );
    }
    if before.is_none_or(|old| old.enabled != route.enabled) {
        set("enabled", route.enabled.into());
    }
    if let Some(note) = &route.description
        && before.is_none_or(|old| old.description != route.description)
    {
        set("description", note.as_str().into());
    }
    Ok(doc.to_string())
}

pub fn print(v: &Value) {
    let status = if v["changed"] == false {
        "Unchanged"
    } else if v["dry_run"] == true {
        "Preview"
    } else {
        "Edited locally"
    };
    println!(
        "{status}  {}",
        v["alias_edit"].as_str().unwrap().escape_debug()
    );
    for key in ["create_if_missing", "enabled", "mailboxes", "description"] {
        if v["before"][key] != v["after"][key] {
            println!("  {key}  {} -> {}", v["before"][key], v["after"][key])
        }
    }
    if v["after"].is_null() {
        println!("Declaration only. Remote alias and ownership unchanged.")
    } else if v["written"] == true {
        println!("Review with mailops plan. No remote changes made.")
    }
}
