use super::*;

/// Probe each account separately. Only report a stage and a fixed diagnostic.
/// Inventory, token values and upstream error bodies must never reach the report.
pub async fn run(config: &Config, offline: bool) -> Value {
    let mut accounts = Map::new();
    let mut ok = true;
    for (name, account) in &config.providers {
        let status = if offline {
            "offline"
        } else {
            match client(account) {
                Err(_) => "check credential source or client settings",
                Ok(provider) => match provider.discover(&Map::new()).await {
                    Ok(_) => "inventory readable",
                    Err(e)
                        if matches!(
                            e.as_str(),
                            "provider authentication or permission denied"
                                | "provider HTTP error 401"
                                | "provider HTTP error 403"
                        ) =>
                    {
                        "access denied, check token and permissions"
                    }
                    Err(e)
                        if e.starts_with("provider rate limited (429)")
                            || e == "provider HTTP error 429" =>
                    {
                        "rate limited, wait before retrying"
                    }
                    Err(_) => {
                        "inventory unavailable, check connectivity, endpoint and API compatibility"
                    }
                },
            }
        };
        ok &= matches!(status, "offline" | "inventory readable");
        accounts.insert(name.clone(),json!({"provider":account.kind,"credential_variable":account.api_key_env,"status":status}));
    }
    json!({"configuration":"valid","ok":ok,"accounts":accounts,"writes":"not tested"})
}
