use super::*;

pub const CAPS: Capabilities = Capabilities {
    read_only_identities: Some(IdentityScope::Directory),
    mailboxes: Support::ReadOnly,
    routing: Support::ReadOnly,
    enabled: Support::ReadOnly,
    ..INSPECTION
};

/// Alias assignment is independent of the owner's sign-in status.
pub fn user(
    s: &mut Snapshot,
    id: String,
    address: String,
    active: bool,
    aliases: impl IntoIterator<Item = String>,
) -> Result<()> {
    let address = address.to_ascii_lowercase();
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        || s.aliases.contains_key(&address)
        || s.mailboxes
            .insert(
                address.clone(),
                Mailbox {
                    id: id.clone(),
                    verified: false,
                },
            )
            .is_some()
    {
        return Err("invalid or duplicate directory user".into());
    }
    s.identities.push(Identity::DirectoryUser {
        address: address.clone(),
        active,
    });
    for alias in aliases {
        let alias = alias.to_ascii_lowercase();
        if !mailops_core::email(&alias)
            || s.mailboxes.contains_key(&alias)
            || s.aliases
                .insert(
                    alias.clone(),
                    Alias {
                        id: format!("{id}:{alias}"),
                        enabled: true,
                        description: String::new(),
                        mailboxes: vec![address.clone()],
                    },
                )
                .is_some()
        {
            return Err("invalid or ambiguous directory alias".into());
        }
    }
    Ok(())
}
