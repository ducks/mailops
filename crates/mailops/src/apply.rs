use super::*;
use mailops_core::provider::{Change, Writer};
use storage::Entry;

pub async fn apply(
    store: &mut Store,
    mut plan: mailops_core::Plan,
    reviewed: &mailops_core::Plan,
) -> Outcome {
    plan.current(reviewed).map_err(invalid)?;
    let mut clients = Map::new();
    for (name, a) in &plan.desired.providers {
        clients.insert(name.clone(), client(a).map_err(remote)?);
    }
    for action in &plan.actions {
        clients[&action.account]
            .preflight(action)
            .await
            .map_err(remote)?
    }
    let start = store.state.journal.len();
    for action in &plan.actions {
        store.state.journal.push(Entry {
            action: action.clone(),
            status: "skipped".into(),
        })
    }
    for (i, a) in plan.actions.iter().enumerate() {
        let entry = start + i;
        store.state.journal[entry].status = "uncertain".into();
        store.flush().map_err(local)?;
        let expected = plan.observed.get_mut(&a.account).unwrap();
        if let Err(reason) = mailops_core::reconcile::step(&clients[&a.account], a, expected).await
        {
            use mailops_core::reconcile::StepError;
            let reason = match reason {
                StepError::BeforeWrite(reason) => {
                    store.state.journal[entry].status = "failed".into();
                    reason
                }
                StepError::Uncertain(reason) => reason,
            };
            store.flush().map_err(local)?;
            return Err(remote(format!(
                "{reason}; stopped at {}; inspect status",
                a.resource
            )));
        }
        if matches!(a.change, Change::Create { .. }) {
            let owner = mailops_core::observed_owner(&plan.desired, &plan.observed, &a.resource)
                .map_err(invalid)?;
            store.state.managed.insert(a.resource.clone(), owner);
        }
        store.state.journal[entry].status = "completed".into();
        store.flush().map_err(local)?;
    }
    Ok(json!({"completed":plan.actions.len()}))
}
