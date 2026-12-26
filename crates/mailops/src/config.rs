use super::*;
use mailops_core::document::{Document, DomainFile};
use std::{os::unix::fs::DirBuilderExt, path::Path};

#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Preview one file per domain, or write the split with a private backup.
    Split {
        #[arg(long)]
        yes: bool,
    },
}

pub struct Files {
    root: PathBuf,
    original: String,
    document: Document,
    parts: Vec<DomainFile>,
}

fn part_path(root: &Path, name: &str) -> Result<PathBuf> {
    let mut path = root
        .parent()
        .ok_or("missing configuration parent")?
        .to_owned();
    for component in name.split('/') {
        path.push(component);
        if path
            .symlink_metadata()
            .map_err(|_| "missing or inaccessible include")?
            .is_symlink()
        {
            return Err("symlinked includes are not supported".into());
        }
    }
    if !path.is_file() {
        return Err("expected regular include file".into());
    }
    Ok(path)
}

impl Files {
    pub fn load(path: &Path) -> std::result::Result<Self, (u8, String)> {
        let root = path.canonicalize().map_err(local)?;
        let original = fs::read_to_string(&root).map_err(local)?;
        Self::read(root, original).map_err(invalid)
    }
    fn read(root: PathBuf, original: String) -> Result<Self> {
        let document = Document::parse(&original)?;
        let mut parts = Vec::new();
        for (i, name) in document.paths.iter().enumerate() {
            let read = || {
                let path = part_path(&root, name)?;
                let text = fs::read_to_string(path).map_err(|_| "cannot read domain file")?;
                DomainFile::parse(&text)
            };
            parts.push(read().map_err(|e| format!("include #{}: {e}", i + 1))?);
        }
        Ok(Self {
            root,
            original,
            document,
            parts,
        })
    }
    pub fn health(&self) -> mailops_core::health::Health {
        self.document.health.clone().unwrap_or_default()
    }
    pub fn resolved(&self) -> Result<Config> {
        self.document.resolve(&self.parts)
    }

    pub fn merge_senders(mut self, incoming: Config) -> std::result::Result<(), (u8, String)> {
        let root = &mut self.document.root;
        root.providers.extend(incoming.providers);
        for (account, senders) in incoming.senders {
            let old = root.senders.entry(account).or_default();
            let mut index: std::collections::BTreeMap<_, _> =
                old.drain(..).map(|s| (s.subject.clone(), s)).collect();
            for item in senders {
                index.insert(item.subject.clone(), item);
            }
            old.extend(index.into_values());
        }
        let desired = self.resolved().map_err(invalid)?;
        desired.validate(resolve).map_err(invalid)?;
        let body = self.document.render().map_err(invalid)?;
        let checked = Self::read(self.root.clone(), body.clone()).map_err(invalid)?;
        if checked.resolved().map_err(invalid)? != desired
            || checked.document.health != self.document.health
            || fs::read_to_string(&self.root).map_err(local)? != self.original
        {
            return Err(local("configuration changed during import"));
        }
        save(&self.root, body.as_bytes(), true).map_err(local)
    }
    pub fn format(&self, check: bool) -> Outcome {
        let mut files = vec![(self.root.clone(), self.document.render().map_err(invalid)?)];
        for (part, name) in self.parts.iter().zip(&self.document.paths) {
            files.push((
                part_path(&self.root, name).map_err(invalid)?,
                part.render().map_err(invalid)?,
            ))
        }
        for (path, formatted) in files {
            if check {
                if fs::read_to_string(path).map_err(local)? != formatted {
                    return Err(invalid("configuration needs formatting".into()));
                }
            } else {
                save(&path, formatted.as_bytes(), true).map_err(local)?
            }
        }
        Ok(json!("configuration formatted"))
    }
    pub fn split(&self, yes: bool) -> Outcome {
        if !self.parts.is_empty() {
            return Err(invalid(
                "configuration already includes domain files".into(),
            ));
        }
        let mut root = self.document.root.clone();
        let domains = std::mem::take(&mut root.domains);
        if domains.is_empty() {
            return Err(invalid("no domains to split".into()));
        }
        let stem = self
            .root
            .file_stem()
            .and_then(|n| n.to_str())
            .filter(|s| !s.starts_with('.'))
            .ok_or_else(|| local("expected a non-hidden config filename"))?;
        let folder = format!("{stem}.d");
        let parent = self.root.parent().unwrap();
        let dir = parent.join(&folder);
        if dir.try_exists().map_err(local)? {
            return Err(local("destination directory already exists"));
        }
        let mut document = Document {
            health: self.document.health.clone(),
            root,
            paths: Vec::new(),
        };
        let mut files = Vec::new();
        for (i, (name, zone)) in domains.into_iter().enumerate() {
            let filename = if name.len() > 250 {
                format!("domain-{}.toml", i + 1)
            } else {
                format!("{name}.toml")
            };
            document.paths.push(format!("{folder}/{filename}"));
            let part = DomainFile {
                domains: Map::from([(name, zone)]),
            };
            files.push((dir.join(filename), part.render().map_err(invalid)?));
        }
        let text = document.render().map_err(invalid)?;
        Document::parse(&text).map_err(invalid)?;
        let backup = format!(
            ".mailops/{}.before-split.toml",
            self.root.file_name().unwrap().to_string_lossy()
        );
        let summary =
            json!({"domain_files":files.len(),"directory":folder,"backup":backup,"written":yes});
        if !yes {
            return Ok(summary);
        }
        // Keep ownership and journal data in place. Publish the root last.
        let _lock = Store::open(&self.root).map_err(local)?;
        save(&parent.join(backup), self.original.as_bytes(), false).map_err(local)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(local)?;
        for (path, body) in files {
            save(&path, body.as_bytes(), false).map_err(local)?
        }
        let staged = Self::read(self.root.clone(), text.clone()).map_err(invalid)?;
        if staged.document.health != self.document.health
            || staged.resolved().map_err(invalid)? != self.document.root
            || fs::read_to_string(&self.root).map_err(local)? != self.original
        {
            return Err(local(
                "configuration changed during split; original root preserved",
            ));
        }
        save(&self.root, text.as_bytes(), true).map_err(local)?;
        Ok(summary)
    }
}

impl Files {
    /// Route an edit to the owning file, then verify the complete parsed result.
    pub fn edit_domain(
        mut self,
        domain: &str,
        desired: &Config,
        dry_run: bool,
        patch: impl FnOnce(&str) -> Result<String>,
    ) -> std::result::Result<(), (u8, String)> {
        let index = self
            .parts
            .iter()
            .position(|p| p.domains.contains_key(domain));
        let path = match index {
            Some(i) => part_path(&self.root, &self.document.paths[i]).map_err(invalid)?,
            None => self.root.clone(),
        };
        let file = fs::File::open(&path).map_err(local)?;
        file.try_lock()
            .map_err(|_| local("configuration locked by another edit"))?;
        let source = fs::read_to_string(&path).map_err(local)?;
        let current = Self::load(&self.root)?;
        if current.original != self.original
            || current.resolved().map_err(invalid)? != self.resolved().map_err(invalid)?
        {
            return Err(local("configuration changed during edit; retry"));
        }
        let canonical = match index {
            Some(i) => self.parts[i].render(),
            None => self.document.render(),
        }
        .map_err(invalid)?;
        let output = if source == canonical {
            // Preserve fmt --check for normalized imports without sorting handwritten TOML.
            let zone = desired.domains[domain].clone();
            if let Some(i) = index {
                self.parts[i].domains.insert(domain.into(), zone);
                self.parts[i].render()
            } else {
                self.document.root.domains.insert(domain.into(), zone);
                self.document.render()
            }
        } else {
            patch(&source)
        }
        .map_err(invalid)?;
        if let Some(i) = index {
            self.parts[i] = DomainFile::parse(&output).map_err(invalid)?;
        } else {
            self.document = Document::parse(&output).map_err(invalid)?;
        }
        if self.resolved().map_err(invalid)? != *desired {
            return Err(local("edit would change unrelated settings"));
        }
        if !dry_run {
            if fs::read_to_string(&path).map_err(local)? != source {
                return Err(local("configuration changed during edit; retry"));
            }
            save(&path, output.as_bytes(), true).map_err(local)?;
        }
        Ok(())
    }
}
