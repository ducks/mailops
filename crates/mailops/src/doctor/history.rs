//! Local observations are independent of ownership, plans and the apply journal.
use super::*;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) mod dkim;
const KEEP: usize = 30;

pub(super) fn digest(value: &impl Serialize) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::digest::{SHA256, digest};
    URL_SAFE_NO_PAD.encode(digest(
        &SHA256,
        &serde_json::to_vec(value).expect("serializable fingerprint"),
    ))
}

#[derive(Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Clone)]
struct Key {
    account: String,
    domain: Option<String>,
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    region: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Observation {
    #[serde(flatten)]
    key: Key,
    status: Status,
    fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selectors: Option<dkim::Samples>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    legacy_pending: bool,
}
#[derive(Serialize, Deserialize)]
struct Event {
    #[serde(flatten)]
    alert: Alert,
    #[serde(flatten)]
    changes: dkim::Changes,
}

// Only this aggregate is sent, including when retrying persisted events.
#[derive(Serialize, Deserialize)]
struct Alert {
    #[serde(flatten)]
    key: Key,
    previous: Option<Status>,
    status: Status,
    dns_changed: bool,
    #[serde(default)]
    sender_changed: bool,
}
#[derive(Serialize, Deserialize)]
struct Run {
    timestamp: u64,
    events: Vec<Event>,
    pending: bool,
}
#[derive(Serialize, Deserialize)]
struct History {
    version: u8,
    latest: Vec<Observation>,
    runs: Vec<Run>,
}
impl History {
    fn record(&mut self, results: &[Finding], inventory: &dkim::Inventory, notify: bool) -> bool {
        let before: std::collections::BTreeMap<_, _> = std::mem::take(&mut self.latest)
            .into_iter()
            .map(|obs| (obs.key.clone(), obs))
            .collect();
        let mut events = vec![];
        let mut drift = false;
        for f in results {
            let key = Key {
                account: f.account.clone(),
                domain: f.domain.clone(),
                id: f.check.id.into(),
                subject_id: f.subject_id.clone(),
                provider: f.provider.clone(),
                region: f.region.clone(),
            };
            let old = before.get(&key);
            let previous = old.map(|o| o.status);
            let last = old.and_then(|o| o.fingerprint.as_ref());
            let current = f.fingerprint.as_ref();
            let aggregate_changed = last.zip(current).is_some_and(|(a, b)| a != b);
            let samples = dkim::samples_for(inventory, f);
            let prior = old.and_then(|o| o.selectors.as_ref());
            let legacy =
                last.is_some() && (prior.is_none() || old.is_some_and(|o| o.legacy_pending));
            let (selectors, changes, different) = if let Some(samples) = samples {
                let (next, mut changes) = dkim::advance(samples, prior, !f.inventory_unavailable);
                // The aggregate is compatible with v1, but can lag individual
                // selectors during outages. Only use it for migration.
                changes.resolved_data_changed = legacy && aggregate_changed;
                let different = changes.any();
                (Some(next), changes, different)
            } else {
                (prior.cloned(), dkim::Changes::default(), aggregate_changed)
            };
            let dns_changed = different && f.check.category == "dns";
            let sender_changed = different && !dns_changed;
            drift |= dns_changed;
            let changed = match previous {
                None | Some(Skip) => matches!(f.status, Warn | Fail | Unknown),
                Some(status) => status != f.status,
            };
            if changed || different {
                events.push(Event {
                    changes,
                    alert: Alert {
                        key: key.clone(),
                        previous,
                        status: f.status,
                        dns_changed,
                        sender_changed,
                    },
                });
            }
            self.latest.push(Observation {
                key,
                status: f.status,
                fingerprint: current.or(last).cloned(),
                legacy_pending: selectors.is_some() && legacy && current.is_none(),
                selectors,
            });
        }
        // Remote-only subjects cannot be enumerated during an API outage.
        let unavailable: std::collections::BTreeSet<_> = results
            .iter()
            .filter(|r| {
                r.inventory_unavailable
                    || r.check.category == "sender" && r.subject_id.is_none() && r.status == Unknown
            })
            .map(|r| &r.account)
            .collect();
        if !unavailable.is_empty() {
            let keys: std::collections::BTreeSet<_> =
                self.latest.iter().map(|o| o.key.clone()).collect();
            for mut old in before.into_values() {
                if unavailable.contains(&old.key.account)
                    && (old.key.subject_id.is_some() || old.key.id == DKIM.id)
                    && !keys.contains(&old.key)
                {
                    old.status = Unknown;
                    self.latest.push(old);
                }
            }
        }
        self.runs.push(Run {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            pending: notify && !events.is_empty(),
            events,
        });
        if self.runs.len() > KEEP {
            let first = self
                .runs
                .iter()
                .take(KEEP)
                .position(|r| !r.pending)
                .expect("space reserved before recording");
            self.runs.remove(first);
        }
        drift
    }
}

pub(super) struct Session {
    _lock: File,
    path: PathBuf,
    data: History,
    webhook: Option<reqwest::Url>,
}
impl Session {
    pub(super) fn open(
        config: &Path,
        opt: &Options,
        selected: &[Check],
    ) -> std::result::Result<Self, (u8, String)> {
        let webhook = if opt.notify {
            Some(std::env::var("MAILOPS_WEBHOOK_URL").ok()
                .and_then(|s|reqwest::Url::parse(&s).ok())
                .filter(|u|u.scheme()=="https" && u.username().is_empty() && u.password().is_none() && u.fragment().is_none())
                .ok_or_else(||invalid("set MAILOPS_WEBHOOK_URL to an HTTPS endpoint without userinfo or fragment".into()))?)
        } else {
            None
        };
        let config = config.canonicalize().map_err(local)?;
        let root = config.parent().unwrap().join(".mailops");
        storage::private_dir(&root, false).map_err(local)?;
        let dir = root.join("health");
        storage::private_dir(&dir, false).map_err(local)?;
        let checks: Vec<_> = selected.iter().map(|c| c.id).collect();
        let scope = digest(&(
            config.file_name().unwrap().as_encoded_bytes(),
            &opt.provider,
            &opt.domain,
            checks,
            opt.check.is_empty(),
            opt.notify,
        ));
        let folder = dir.join(scope);
        storage::private_dir(&folder, false).map_err(local)?;
        let lock = File::open(&folder).map_err(local)?;
        lock.try_lock()
            .map_err(|_| local("health history in use"))?;
        let path = folder.join("history.json");
        let data: History = match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => History {
                version: 1,
                latest: vec![],
                runs: vec![],
            },
            Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o077 == 0 => {
                serde_json::from_slice(&fs::read(&path).map_err(local)?)
                    .map_err(|_| local("invalid health history"))?
            }
            _ => return Err(local("expected private health history (0600)")),
        };
        if data.version != 1 || data.runs.len() > KEEP {
            return Err(local("unsupported health history"));
        }
        Ok(Self {
            _lock: lock,
            path,
            data,
            webhook,
        })
    }
    fn save(&self) -> io::Result<()> {
        save(&self.path, &serde_json::to_vec(&self.data)?, true)
    }
    async fn flush(&mut self, limit: Duration) -> io::Result<bool> {
        let pending: Vec<_> = self
            .data
            .runs
            .iter()
            .filter(|r| r.pending)
            .map(|r| {
                let events: Vec<_> = r.events.iter().map(|e| &e.alert).collect();
                json!({"timestamp":r.timestamp,"events":events})
            })
            .collect();
        let Some(url) = self.webhook.clone() else {
            return Ok(false);
        };
        if !deliver(url, &pending, limit).await {
            return Ok(false);
        }
        for run in &mut self.data.runs {
            run.pending = false;
        }
        self.save()?;
        Ok(true)
    }
    pub(super) async fn finish(
        mut self,
        results: &[Finding],
        inventory: &dkim::Inventory,
        limit: Duration,
        report: &mut Value,
    ) -> std::result::Result<(), (u8, String)> {
        if self.data.runs.len() == KEEP
            && self.data.runs.iter().all(|r| r.pending)
            && !self.flush(limit).await.map_err(local)?
        {
            return Err(local("health alert backlog full, restore webhook delivery"));
        }
        let drift = self.data.record(results, inventory, self.webhook.is_some());
        if self.data.latest.iter().any(|o| {
            o.selectors
                .as_ref()
                .is_some_and(|s| s.len() > dkim::MAX_SELECTORS)
        }) {
            return Err(local(format!(
                "health history supports at most {} DKIM selectors per account and domain",
                dkim::MAX_SELECTORS
            )));
        }
        self.save().map_err(local)?;
        if drift && report["exit_code"] == 0 {
            report["exit_code"] = json!(4);
            report["ok"] = json!(false);
        }
        if self.data.runs.iter().any(|r| r.pending) {
            if self.flush(limit).await.map_err(local)? {
                report["notification"] = json!("delivered");
            } else {
                report["notification"] = json!("pending");
                report["exit_code"] = json!(3);
                report["ok"] = json!(false);
            }
        }
        report["history"] = json!(self.data.runs.last());
        Ok(())
    }
}

async fn deliver(url: reqwest::Url, runs: &[Value], limit: Duration) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(limit)
        .build()
    else {
        return false;
    };
    client
        .post(url)
        .json(&json!({"version":1,"runs":runs}))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
    };

    fn finding(status: Status) -> Finding {
        IMAP_AUTH.finding(
            "workspace",
            Some("mail.example.org"),
            Instant::now(),
            status,
            "sensitive response",
        )
    }

    #[test]
    fn repeated_failures_are_quiet_and_pending_events_survive_rotation() {
        let mut h = History {
            version: 1,
            latest: vec![],
            runs: vec![],
        };
        for _ in 0..KEEP + 4 {
            h.record(&[finding(Fail)], &Default::default(), true);
        }
        assert_eq!(h.runs.len(), KEEP);
        assert_eq!(h.runs.iter().filter(|r| r.pending).count(), 1);
        assert_eq!(h.runs[0].events[0].alert.previous, None);
        assert!(h.runs.last().unwrap().events.is_empty());
        h.record(&[finding(Skip)], &Default::default(), true);
        assert_eq!(h.runs.last().unwrap().events[0].alert.status, Skip);
    }

    #[tokio::test]
    async fn oversized_selector_inventory_leaves_history_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.json");
        let session = Session {
            _lock: File::open(dir.path()).unwrap(),
            path: path.clone(),
            data: History {
                version: 1,
                latest: vec![],
                runs: vec![],
            },
            webhook: None,
        };
        session.save().unwrap();
        let before = fs::read(&path).unwrap();
        let samples = (0..=dkim::MAX_SELECTORS)
            .map(|n| (format!("s{n}"), dkim::Sample::default()))
            .collect();
        let inventory =
            dkim::Inventory::from([(("workspace".into(), "mail.example.org".into()), samples)]);
        let dns = DKIM.finding(
            "workspace",
            Some("mail.example.org"),
            Instant::now(),
            Unknown,
            "timeout",
        );
        let error = session
            .finish(&[dns], &inventory, Duration::from_secs(1), &mut json!({}))
            .await
            .unwrap_err();
        assert_eq!(error.0, 1);
        assert_eq!(before, fs::read(&path).unwrap());
    }

    #[tokio::test]
    async fn retries_pending_imap_alert_with_recovery_and_omits_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.json");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = reqwest::Url::parse(&format!("http://{}/hook", listener.local_addr().unwrap()))
            .unwrap();
        let capture = std::thread::spawn(move || {
            let mut bodies = vec![];
            for code in ["302 Found", "204 No Content"] {
                let (mut conn, _) = listener.accept().unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&mut conn);
                let mut len = 0;
                for line in reader.by_ref().lines() {
                    let line = line.unwrap();
                    if line.is_empty() {
                        break;
                    }
                    if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                        len = n.parse().unwrap();
                    }
                }
                let mut bytes = vec![0; len];
                reader.read_exact(&mut bytes).unwrap();
                bodies.push(serde_json::from_slice::<Value>(&bytes).unwrap());
                write!(
                    conn,
                    "HTTP/1.1 {code}\r\nLocation: /redirect\r\nContent-Length: 0\r\n\r\n"
                )
                .unwrap();
            }
            bodies
        });
        for (status, path_hash, expected) in [
            (Pass, "old", Value::Null),
            (Fail, "new", json!("pending")),
            (Pass, "new", json!("delivered")),
            (Pass, "new", Value::Null),
        ] {
            let data = if path.exists() {
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap()
            } else {
                History {
                    version: 1,
                    latest: vec![],
                    runs: vec![],
                }
            };
            let session = Session {
                _lock: File::open(dir.path()).unwrap(),
                path: path.clone(),
                data,
                webhook: Some(url.clone()),
            };
            let mut report = json!({"exit_code":0});
            let sample = dkim::Sample {
                validation: dkim::Validation::Valid,
                path: Some(digest(&path_hash)),
                target: Some("secret.example.org".into()),
                record: Some(digest(&"record")),
                key: Some(digest(&"public")),
            };
            let inventory = dkim::Inventory::from([(
                ("workspace".into(), "mail.example.org".into()),
                Map::from([("private-selector".into(), sample)]),
            )]);
            let dns = DKIM.finding(
                "workspace",
                Some("mail.example.org"),
                Instant::now(),
                Pass,
                "sensitive",
            );
            session
                .finish(
                    &[finding(status), dns],
                    &inventory,
                    Duration::from_secs(3),
                    &mut report,
                )
                .await
                .unwrap();
            assert_eq!(report["notification"], expected);
            if expected == "pending" {
                assert_eq!(report["exit_code"], 3);
                let mut saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                // Retry a legacy event alongside a new local selector transition.
                let events = &mut saved["runs"][1]["events"];
                events[0].as_object_mut().unwrap().remove("sender_changed");
                assert_eq!(
                    events[1]["selectors"]["private-selector"]["key"],
                    "unchanged"
                );
                fs::write(&path, saved.to_string()).unwrap();
            }
        }
        let bodies = capture.join().unwrap();
        assert_eq!(bodies[0]["runs"][0], bodies[1]["runs"][0]);
        let alert = &bodies[0]["runs"][0]["events"][1];
        assert_eq!(
            alert,
            &json!({"account":"workspace","domain":"mail.example.org","id":"dns.dkim","status":"pass","previous":"pass","dns_changed":true,"sender_changed":false})
        );
        let recovered = &bodies[1]["runs"][1]["events"][0];
        assert_eq!(recovered["id"], "auth.imap");
        assert_eq!(recovered["previous"], "fail");
        assert_eq!(recovered["status"], "pass");
        assert!(!format!("{bodies:?}").contains("sensitive"));
        assert!(!fs::read_to_string(path).unwrap().contains("sensitive"));
    }
}
