use mailops_provider::{Action, Change, Snapshot, Writer};

#[derive(Debug)]
pub enum StepError {
    BeforeWrite(String),
    Uncertain(String),
}

/// Check the entire account before and after a single mutation. Advance the
/// expected snapshot only if all normalized fields agree with the reviewed edit.
pub async fn step(
    provider: &impl Writer,
    action: &Action,
    expected: &mut Snapshot,
) -> Result<(), StepError> {
    use StepError::*;
    if provider.refresh(expected).await.map_err(BeforeWrite)? != *expected {
        return Err(BeforeWrite("concurrent provider change".into()));
    }
    let assigned = provider
        .execute(action, expected)
        .await
        .map_err(Uncertain)?;
    let mut next = expected.clone();
    let key = action.resource.clone();
    match &action.change {
        Change::Create { after } => {
            let mut new = after.clone();
            new.id = assigned.ok_or_else(|| Uncertain("missing created ID".into()))?;
            next.aliases.insert(key, new);
        }
        Change::Toggle { after, .. } | Change::Update { after, .. } => {
            next.aliases.insert(key, after.clone());
        }
        Change::ConfigureDomain { after, .. } => {
            next.domains.insert(key, after.clone());
        }
    }
    if provider.refresh(&next).await.map_err(Uncertain)? != next {
        return Err(Uncertain("unexpected post-write state".into()));
    }
    *expected = next;
    Ok(())
}
