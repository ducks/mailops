//! Compare only evidence available at both observations.
use super::*;

pub(crate) type Samples = Map<Sample>;
// Reserve one 32-name list each for health, domain sender assertions and
// provider candidates. Never silently truncate or evict a comparable sample.
pub(super) const MAX_SELECTORS: usize = 3 * 32;

pub(crate) type Inventory = std::collections::BTreeMap<(String, String), Samples>;

pub(crate) fn samples_for<'a>(inventory: &'a Inventory, finding: &Finding) -> Option<&'a Samples> {
    if finding.check.id != DKIM.id {
        return None;
    }
    inventory.get(&(finding.account.clone(), finding.domain.clone()?))
}

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Validation {
    #[default]
    Unknown,
    Missing,
    Revoked,
    Invalid,
    Valid,
    Weak,
    Multiple,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Sample {
    pub validation: Validation,
    pub path: Option<String>,
    pub record: Option<String>,
    pub key: Option<String>,
    #[serde(skip)]
    pub target: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Comparison {
    Unknown,
    Changed,
    Unchanged,
}

fn compare(old: Option<&String>, new: Option<&String>) -> Comparison {
    match old.zip(new) {
        None => Comparison::Unknown,
        Some((a, b)) if a == b => Comparison::Unchanged,
        _ => Comparison::Changed,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Change {
    SelectorMissing,
    SelectorRestored,
    DelegationChanged,
    KeyChanged,
    RecordChanged,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Transition {
    validation: Validation,
    changes: Vec<Change>,
    delegation: Comparison,
    key: Comparison,
}

impl Sample {
    fn transition(&self, old: &Self) -> Option<Transition> {
        use Change::*;
        use Validation::*;
        if self.validation == Unknown || old.validation == Unknown {
            return None;
        }
        let delegation = compare(old.path.as_ref(), self.path.as_ref());
        let key = compare(old.key.as_ref(), self.key.as_ref());
        let mut changes = vec![];
        match (old.validation, self.validation) {
            (Missing, Missing) => (),
            (_, Missing) => changes.push(SelectorMissing),
            (Missing, _) => changes.push(SelectorRestored),
            _ => {
                if delegation == Comparison::Changed {
                    changes.push(DelegationChanged);
                }
                if key == Comparison::Changed {
                    changes.push(KeyChanged);
                } else if self.record != old.record {
                    changes.push(RecordChanged);
                }
            }
        }
        (!changes.is_empty()).then_some(Transition {
            validation: self.validation,
            changes,
            delegation,
            key,
        })
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Changes {
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    selectors: Map<Transition>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    selector_validation: Map<Validation>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    selector_set_changed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) resolved_data_changed: bool,
}

impl Changes {
    pub fn any(&self) -> bool {
        self.selector_set_changed || self.resolved_data_changed || !self.selectors.is_empty()
    }
}

pub(super) fn advance(
    samples: &Samples,
    previous: Option<&Samples>,
    inventory_complete: bool,
) -> (Samples, Changes) {
    let mut next = samples.clone();
    let mut changes = Changes::default();
    if let Some(previous) = previous {
        changes.selector_set_changed = inventory_complete && previous.keys().ne(samples.keys());
        for (selector, old) in previous {
            let Some(current) = next.get_mut(selector) else {
                if !inventory_complete {
                    next.insert(selector.clone(), old.clone());
                }
                continue;
            };
            if let Some(change) = current.transition(old) {
                changes.selectors.insert(selector.clone(), change);
            }
            if current.validation == Validation::Unknown {
                *current = old.clone();
            } else if current.record.is_some() && current.path.is_none() {
                current.path.clone_from(&old.path);
            }
        }
    }
    // Explain initial failures and partial runs even without comparable
    // drift. Validation alone does not trigger a DNS change.
    for (selector, sample) in samples {
        if sample.validation != Validation::Valid && !changes.selectors.contains_key(selector) {
            changes
                .selector_validation
                .insert(selector.clone(), sample.validation);
        }
    }
    (next, changes)
}
