//! Includes belong to configuration files. Plans only contain resolved data.
use super::*;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Includes {
    include: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainFile {
    pub domains: Map<Zone>,
}
impl DomainFile {
    pub fn parse(text: &str) -> Result<Self> {
        let part: Self = toml::from_str(text)
            .map_err(|_| "expected only complete domain declarations in included file")?;
        if part.domains.is_empty() {
            return Err("empty domain file".into());
        }
        Ok(part)
    }
    pub fn render(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|_| "cannot render domain file".into())
    }
}

pub struct Document {
    pub health: Option<health::Health>,
    pub root: Config,
    pub paths: Vec<String>,
}
impl Document {
    pub fn parse(text: &str) -> Result<Self> {
        let mut table: toml::Table = toml::from_str(text).map_err(|e: toml::de::Error| {
            format!("invalid TOML near byte {}", e.span().map_or(0, |s| s.start))
        })?;
        let health = table
            .remove("health")
            .map(|v| {
                v.try_into()
                    .map_err(|_| "invalid health configuration or unknown field")
            })
            .transpose()?;
        let paths: Vec<String> = table
            .remove("include")
            .map(|v| {
                v.try_into()
                    .map_err(|_| "include must be an array of relative TOML paths")
            })
            .transpose()?
            .unwrap_or_default();
        let mut seen = BTreeSet::new();
        for path in &paths {
            if !path.ends_with(".toml")
                || path.split('/').any(|part| {
                    part.is_empty()
                        || part.starts_with('.')
                        || part.contains('\\')
                        || part.chars().any(char::is_control)
                })
                || !seen.insert(path)
            {
                return Err("invalid or duplicate include path".into());
            }
        }
        Ok(Self {
            health,
            root: table
                .try_into()
                .map_err(|_| "invalid root configuration or unknown field")?,
            paths,
        })
    }
    pub fn render(&self) -> Result<String> {
        let mut body = self.root.render()?;
        if let Some(health) = &self.health {
            body.push('\n');
            // Serialize using a wrapper so nested tables keep their health prefix.
            body.push_str(
                &toml::to_string_pretty(&Map::from([("health".into(), health)]))
                    .map_err(|_| "cannot serialize health settings")?,
            );
        }
        if self.paths.is_empty() {
            return Ok(body);
        }
        let header = toml::to_string_pretty(&Includes {
            include: self.paths.clone(),
        })
        .map_err(|_| "cannot render includes")?;
        Ok(format!("{header}{body}"))
    }
    pub fn resolve(&self, parts: &[DomainFile]) -> Result<Config> {
        if parts.len() != self.paths.len() {
            return Err("missing domain files".into());
        }
        let mut config = self.root.clone();
        for part in parts {
            for (name, domain) in &part.domains {
                if config
                    .domains
                    .insert(name.clone(), domain.clone())
                    .is_some()
                {
                    return Err("duplicate domain across configuration files".into());
                }
            }
        }
        if let Some(h) = &self.health {
            h.validate(&config)?;
        }
        Ok(config)
    }
}
