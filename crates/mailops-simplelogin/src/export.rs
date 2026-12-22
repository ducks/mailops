use super::*;

impl SimpleLogin {
    pub(super) async fn export_inventory(&self, managed: &Map<String>) -> Result<Snapshot> {
        let mut snapshot = self.inventory().await?;
        let response = self
            .send(Method::GET, "export/aliases", None, &[404, 405])
            .await?;
        if !response.status().is_success() {
            tracing::warn!("Alias export unavailable. Reading paginated inventory instead");
            return self.paginated(snapshot).await;
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|_| "failed to read SimpleLogin alias export")?;
        let mut aliases = parse_export(&bytes, &snapshot.mailboxes)?;

        // CSV omits IDs. For a small managed subset check each ID directly.
        // Once listing pages costs less, use those instead. Never copy an
        // expected ID into a row without an independent provider observation.
        if !managed.is_empty() && managed.len() >= aliases.len().div_ceil(20) {
            return self.paginated(snapshot).await;
        }
        for (address, id) in managed {
            let id = id
                .parse::<u64>()
                .map_err(|_| "invalid managed SimpleLogin ID")?;
            let Some(row) = aliases.get_mut(address) else {
                // Export excludes aliases pending deletion. Resolve with the full listing.
                return self.paginated(snapshot).await;
            };
            let path = format!("aliases/{id}");
            // SimpleLogin returns 400 when an alias ID no longer exists.
            let response = self.send(Method::GET, &path, None, &[400, 404]).await?;
            if !response.status().is_success() {
                return self.paginated(snapshot).await;
            }
            let current: RemoteAlias = Self::decode(&path, response).await?;
            if current.id != id || !current.email.eq_ignore_ascii_case(address) {
                return self.paginated(snapshot).await;
            }
            *row = current.normalize(&snapshot.mailboxes)?;
        }
        snapshot.aliases = aliases;
        Ok(snapshot)
    }
}

fn parse_export(bytes: &[u8], boxes: &Map<Mailbox>) -> Result<Map<Alias>> {
    const INVALID: &str = "invalid SimpleLogin alias CSV (GET /api/export/aliases)";
    let mut reader = csv::Reader::from_reader(bytes);
    if !reader
        .headers()
        .map_err(|_| INVALID)?
        .iter()
        .eq(["alias", "note", "enabled", "mailboxes"])
    {
        return Err(INVALID.into());
    }
    let mut aliases = Map::new();
    for record in reader.records() {
        let record = record.map_err(|_| INVALID)?;
        let address = record[0].to_ascii_lowercase();
        let enabled = match record[2].to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            _ => return Err(INVALID.into()),
        };
        let mut mailboxes: Vec<_> = record[3]
            .split_ascii_whitespace()
            .map(str::to_ascii_lowercase)
            .collect();
        mailboxes.sort();
        if mailboxes.is_empty()
            || mailboxes.windows(2).any(|w| w[0] == w[1])
            || mailboxes.iter().any(|m| !boxes.contains_key(m))
        {
            return Err("inconsistent exported mailbox association".into());
        }
        let row = Alias {
            id: String::new(),
            enabled,
            description: record[1].to_owned(),
            mailboxes,
        };
        if !address.contains('@') || aliases.insert(address, row).is_some() {
            return Err(INVALID.into());
        }
    }
    Ok(aliases)
}
