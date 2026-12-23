//! An address graph over scoped inventory, or declarations for offline checks.
use super::*;
use crate::provider::{Snapshot, Support};
use Status::*;

pub fn supported(check: Check, caps: Capabilities) -> bool {
    let support = match check.id {
        "routing.verified" => caps.verification,
        "routing.catch_all" => caps.catch_all,
        _ => caps.routing,
    };
    matches!(support, Support::Native | Support::ReadOnly)
}

#[derive(Default)]
pub struct Graph {
    routes: Map<Vec<String>>,
    disabled: BTreeSet<String>,
    missing: BTreeSet<String>,
    defaults: Map<Vec<String>>,
    active: BTreeSet<String>,
    unverified: BTreeSet<String>,
}

fn domain_of(s: &str) -> &str {
    s.rsplit_once('@').map_or("", |(_, d)| d)
}

impl Graph {
    // Dynamic aliases may form intermediate hops outside declared domains.
    pub fn add_inventory(&mut self, config: &Config, account: &str, s: &Snapshot) {
        for (addr, a) in &s.aliases {
            if config
                .domains
                .get(domain_of(addr))
                .is_some_and(|z| z.provider != account)
            {
                continue;
            }
            if a.enabled {
                self.routes
                    .entry(addr.clone())
                    .or_default()
                    .extend(a.mailboxes.clone());
            } else {
                self.disabled.insert(addr.clone());
            }
        }
    }
    pub fn add(
        &mut self,
        config: &Config,
        d: &str,
        snapshot: Option<&Snapshot>,
        caps: Capabilities,
    ) {
        let zone = &config.domains[d];
        let targets = |names: &[String]| {
            names
                .iter()
                .map(|m| config.mailboxes[m].address.to_lowercase())
                .collect::<Vec<_>>()
        };
        if let Some(s) = snapshot {
            for (local, a) in &zone.aliases {
                let addr = format!("{local}@{d}");
                if a.enabled && !a.create_if_missing && !s.aliases.contains_key(&addr) {
                    self.missing.insert(addr);
                }
            }
            if let Some(remote) = s.domains.get(d) {
                if !remote.verified && caps.verification != Support::Unsupported {
                    self.unverified.insert(d.into());
                }
                if remote.catch_all {
                    self.active.insert(d.into());
                    self.defaults.insert(d.into(), remote.mailboxes.clone());
                }
            }
        } else {
            for (local, a) in &zone.aliases {
                let addr = format!("{local}@{d}");
                if a.enabled {
                    self.routes.insert(addr, targets(&a.mailboxes));
                } else {
                    self.disabled.insert(addr);
                }
            }
            if zone.catch_all == Some(true) {
                self.active.insert(d.into());
                self.defaults.insert(
                    d.into(),
                    zone.default_mailbox
                        .as_ref()
                        .map(|m| targets(std::slice::from_ref(m)))
                        .unwrap_or_default(),
                );
            }
        }
    }

    // Iterative depth-first traversal avoids recursion on large imported accounts.
    fn cycle(&self, start: &str) -> bool {
        let mut active = BTreeSet::new();
        let mut done = BTreeSet::new();
        let mut todo = vec![(start, false)];
        while let Some((addr, leave)) = todo.pop() {
            if leave {
                active.remove(addr);
                done.insert(addr);
                continue;
            }
            if done.contains(addr) {
                continue;
            }
            if !active.insert(addr) {
                return true;
            }
            todo.push((addr, true));
            if let Some(next) = self.routes.get(addr) {
                todo.extend(next.iter().map(|dest| (dest.as_str(), false)));
            }
        }
        false
    }
    pub fn inspect(&self, ctx: Context<'_>) -> Vec<Finding> {
        let Context {
            config,
            domain: d,
            policy: p,
            details,
            snapshot,
            caps,
        } = ctx;
        let z = &config.domains[d];
        let start = Instant::now();
        let mut out = vec![];
        let mut emit = |check: Check, status, e: String| {
            out.push(check.finding(&z.provider, Some(d), start, status, e))
        };
        let allowed = |target: &str| {
            p.allow_to
                .as_ref()
                .is_some_and(|v| v.iter().any(|a| a == target))
        };
        let outside = |s: &str| domain_of(s) != d;
        let forbidden = |s: &str| outside(s) && p.isolate == Some(true) && !allowed(domain_of(s));
        let broken = |s: &str| {
            self.disabled.contains(s)
                || self.missing.contains(s)
                || snapshot.is_some_and(|inv| match inv.mailboxes.get(s) {
                    Some(m) => caps.verification != Support::Unsupported && !m.verified,
                    None => caps.mailboxes != Support::Unsupported && !self.routes.contains_key(s),
                })
        };
        let verified = if caps.verification == Support::Unsupported || snapshot.is_none() {
            (Skip, "Verification unavailable")
        } else if self.unverified.contains(d) {
            (Fail, "Provider reports inactive or unverified domain")
        } else if snapshot.is_some_and(|s| s.domains.contains_key(d)) {
            (Pass, "Provider reports verified domain")
        } else if z.catch_all.is_some() || z.default_mailbox.is_some() {
            (Fail, "Declared custom domain missing from inventory")
        } else {
            (Skip, "No custom domain evidence")
        };
        emit(VERIFIED, verified.0, verified.1.into());
        let source = if snapshot.is_some() {
            "observed"
        } else {
            "declared"
        };
        let mut routes = 0;
        let mut chains = 0;
        let mut loops = 0;
        let mut missing = self.missing.iter().filter(|s| domain_of(s) == d).count();
        let mut cross = 0;
        let mut unknown = 0;
        let mut unexpected = 0;
        let mut violations = 0;
        let mut trace = vec![];
        for (addr, targets) in &self.routes {
            if domain_of(addr) != d {
                continue;
            }
            routes += 1;
            let chain = targets.iter().any(|t| self.routes.contains_key(t));
            let cyclic = chain && self.cycle(addr);
            chains += usize::from(chain);
            loops += usize::from(cyclic);
            missing += usize::from(targets.is_empty());
            for target in targets {
                let bad = broken(target);
                missing += usize::from(bad);
                if outside(target) {
                    cross += 1;
                    unknown += usize::from(!config.domains.contains_key(domain_of(target)));
                    violations += usize::from(forbidden(target));
                    if snapshot.is_some()
                        && !z
                            .aliases
                            .get(addr.split_once('@').unwrap().0)
                            .is_some_and(|a| {
                                a.enabled
                                    && a.mailboxes.iter().any(|m| {
                                        config.mailboxes[m].address.eq_ignore_ascii_case(target)
                                    })
                            })
                    {
                        unexpected += 1;
                    }
                }
                if details && (bad || chain || outside(target)) {
                    trace.push(format!("{addr} -> {target}"))
                }
            }
        }
        let suffix = if trace.is_empty() {
            String::new()
        } else {
            format!(" [{}]", trace.join(", "))
        };
        emit(
            ALIASES,
            if missing + loops > 0 {
                Fail
            } else if chains > 0 {
                Warn
            } else {
                Pass
            },
            format!(
                "{routes} {source} active aliases, {chains} chains, {loops} reaching loops, {missing} missing or unavailable aliases/destinations{suffix}"
            ),
        );
        emit(
            BOUNDARY,
            if violations > 0 {
                Fail
            } else if cross > 0 {
                Warn
            } else {
                Pass
            },
            format!(
                "{cross} {source} cross-domain routes, {unknown} to undeclared domains, {unexpected} unexpected, {violations} forbidden. Message alignment unverified{suffix}"
            ),
        );
        if caps.catch_all == Support::Unsupported {
            emit(CATCH, Skip, "Provider has no catch-all inventory".into());
        } else if !self.active.contains(d) {
            if snapshot.map_or(z.catch_all.is_some(), |s| s.domains.contains_key(d)) {
                emit(CATCH, Pass, format!("Catch-all disabled ({source})"))
            } else {
                emit(CATCH, Skip, "No catch-all evidence".into())
            }
        } else {
            let targets = &self.defaults[d];
            let extra = if details {
                format!(" *@{d} -> {}", targets.join(", "))
            } else {
                String::new()
            };
            let unexpected = z.catch_all != Some(true);
            let denied = p.allow_catch_all == Some(false) || targets.iter().any(|t| forbidden(t));
            let invalid = targets.iter().any(|t| broken(t) || self.cycle(t));
            let cross = targets.iter().filter(|t| outside(t)).count();
            let ambiguity = if targets.len() != 1 {
                " Destination ambiguous."
            } else {
                ""
            };
            emit(
                CATCH,
                if denied || invalid || z.catch_all == Some(false) {
                    Fail
                } else {
                    Warn
                },
                format!(
                    "Catch-all enabled ({source}), {} destinations, {cross} cross-domain, unexpected={unexpected}, forbidden={denied}, unavailable or looping={invalid}.{ambiguity} Bounce handling unverified.{extra}",
                    targets.len()
                ),
            );
        }
        out
    }
}

pub struct Context<'a> {
    pub config: &'a Config,
    pub domain: &'a str,
    pub policy: &'a Policy,
    pub details: bool,
    pub snapshot: Option<&'a Snapshot>,
    pub caps: Capabilities,
}
