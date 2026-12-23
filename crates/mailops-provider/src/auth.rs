//! Only the operator environment can configure an executable. No shell, arguments
//! or token cache are read from the project or from saved plans.
use mailops_core::Account;
use mailops_core::provider::{Map, Result};
use serde::Deserialize;
use std::process::{Command, Stdio};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Helper {
    provider: String,
    base_url: Option<String>,
    argv: Vec<String>,
}

enum Source {
    Helper(Command),
    Value(String),
}
fn source(a: &Account) -> Result<Source> {
    let helpers: Map<Helper> = match std::env::var("MAILOPS_AUTH_HELPERS") {
        Ok(s) => serde_json::from_str(&s).map_err(|_| "invalid MAILOPS_AUTH_HELPERS")?,
        Err(std::env::VarError::NotPresent) => Map::new(),
        Err(_) => return Err("invalid MAILOPS_AUTH_HELPERS".into()),
    };
    let key = &a.api_key_env;
    let raw = std::env::var_os(key);
    if let Some(h) = helpers.get(key) {
        if raw.is_some() {
            return Err("choose one credential source per account".into());
        }
        if h.provider != a.kind || h.base_url != a.base_url {
            return Err("credential helper provider or endpoint mismatch".into());
        }
        let (cmd, args) = h.argv.split_first().ok_or("empty credential helper")?;
        if !std::path::Path::new(cmd).is_absolute() {
            return Err("use an absolute credential helper path".into());
        }
        let mut command = Command::new(cmd);
        command
            .args(args)
            .current_dir("/")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .env_remove("MAILOPS_AUTH_HELPERS");
        Ok(Source::Helper(command))
    } else {
        Ok(Source::Value(
            raw.and_then(|v| v.into_string().ok())
                .ok_or_else(|| format!("set {key}"))?,
        ))
    }
}
fn decode(output: std::io::Result<std::process::Output>) -> Result<String> {
    let output = output.map_err(|_| "credential helper unavailable")?;
    if !output.status.success() {
        return Err("credential helper failed".into());
    }
    Ok(String::from_utf8(output.stdout)
        .map_err(|_| "invalid helper output")?
        .trim_end_matches(['\r', '\n'])
        .to_owned())
}
pub(super) fn token(a: &Account) -> Result<String> {
    check(match source(a)? {
        Source::Value(s) => s,
        Source::Helper(mut cmd) => decode(cmd.output())?,
    })
}
pub async fn credential(a: &Account) -> Result<String> {
    check(match source(a)? {
        Source::Value(s) => s,
        Source::Helper(cmd) => decode(
            tokio::process::Command::from(cmd)
                .kill_on_drop(true)
                .output()
                .await,
        )?,
    })
}
fn check(value: String) -> Result<String> {
    if value.trim().is_empty() || value.contains(['\r', '\n']) {
        return Err("expected a single nonempty credential".into());
    }
    Ok(value)
}
