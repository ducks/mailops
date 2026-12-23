//! Read-only DNS checks. Only compare operator-supplied records.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Subcommand)]
pub enum Dns {
    Records(Query),
    Check(Query),
    Diff(Query),
}
#[derive(clap::Args)]
pub struct Query {
    domain: String,
    /// JSON array of verified {name, type, value} records.
    #[arg(long)]
    file: PathBuf,
}
#[derive(Serialize, Deserialize, Ord, PartialOrd, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
struct Record {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    value: String,
}
pub(crate) fn command(name: &str, kind: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("dig");
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .args([
            "-r",
            "+time=4",
            "+tries=1",
            "+noall",
            "+comments",
            "+answer",
            "-q",
            &format!("{name}."),
            "-t",
            kind,
        ]);
    cmd
}

fn lookup(name: &str, kind: &str) -> Result<Vec<String>> {
    let result = command(name, kind)
        .output()
        .map_err(|_| "install dig for DNS inspection")?;
    let output = String::from_utf8_lossy(&result.stdout);
    if !result.status.success()
        || !(output.contains("status: NOERROR,") || output.contains("status: NXDOMAIN,"))
    {
        return Err("DNS query failed".into());
    }
    Ok(output
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            if !columns.next()?.eq_ignore_ascii_case(&format!("{name}.")) {
                return None;
            }
            columns.next()?;
            columns.next()?;
            if columns.next()? != kind {
                return None;
            }
            let data = columns.collect::<Vec<_>>().join(" ");
            Some(if kind == "TXT" {
                data.trim_matches('"').replace("\" \"", "")
            } else {
                data.to_lowercase()
            })
        })
        .collect())
}
pub fn run(cmd: &Dns) -> Outcome {
    let (Dns::Records(q) | Dns::Check(q) | Dns::Diff(q)) = cmd;
    if !mailops_core::domain(&q.domain) {
        return Err(invalid("invalid DNS domain".into()));
    }
    let records: Vec<Record> = serde_json::from_slice(&fs::read(&q.file).map_err(local)?)
        .map_err(|_| invalid("invalid DNS record file".into()))?;
    if records.is_empty() {
        return Err(invalid("missing expected DNS records".into()));
    }
    let mut queries = BTreeSet::new();
    let mut zone = vec![];
    for r in &records {
        if !(r.name == q.domain || r.name.ends_with(&format!(".{}", q.domain)))
            || !mailops_core::domain(&r.name.replace('_', "x"))
            || r.value.is_empty()
            || r.value.chars().any(char::is_control)
        {
            return Err(invalid(
                "invalid DNS record or name outside requested domain".into(),
            ));
        }
        let data = match r.kind.as_str() {
            "TXT" if r.value.len() <= 255 => json!(r.value).to_string(),
            "MX" | "CNAME"
                if r.value.ends_with('.')
                    && r.value.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b".- ".contains(&b)
                    }) =>
            {
                r.value.clone()
            }
            _ => {
                return Err(invalid(
                    "expected TXT (<=255 bytes), MX or CNAME with absolute target".into(),
                ));
            }
        };
        queries.insert((&r.name, &r.kind));
        zone.push(format!("{}. IN {} {data}", r.name, r.kind))
    }
    let warning = "MX changes can disrupt mail delivery. Never replace existing MX records without a cutover plan.";
    if matches!(cmd, Dns::Records(_)) {
        return Ok(json!({"records":zone,"warning":warning}));
    }
    let mut actual = BTreeSet::new();
    for (name, kind) in queries {
        for value in lookup(name, kind).map_err(remote)? {
            actual.insert(Record {
                name: name.clone(),
                kind: kind.clone(),
                value,
            });
        }
    }
    let expected = BTreeSet::from_iter(records);
    let missing: Vec<_> = expected.difference(&actual).collect();
    let extra_mx: Vec<_> = actual
        .difference(&expected)
        .filter(|r| r.kind == "MX")
        .collect();
    let mut answer = json!({"missing":missing,"unexpected_mx":extra_mx,"drift":!missing.is_empty()||!extra_mx.is_empty(),"warning":warning});
    if matches!(cmd, Dns::Diff(_)) {
        answer["observed"] = json!(actual)
    }
    Ok(answer)
}
