use mailops_core::Managed;
use mailops_core::provider::Action;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};
type Io<T> = io::Result<T>;
pub fn save(path: &Path, data: &[u8], replace: bool) -> Io<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(path)?;
    } else {
        tmp.persist_noclobber(path)?;
    }
    File::open(dir)?.sync_all()
}
#[derive(Serialize, Deserialize, Default)]
pub struct State {
    pub managed: Managed,
    #[serde(default)]
    pub ownership_revision: u64,
    pub journal: Vec<Entry>,
}
#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub action: Action,
    pub status: String,
}
pub fn private_dir(root: &Path, preview: bool) -> Io<bool> {
    if preview {
        if !root.try_exists()? {
            return Ok(false);
        }
    } else {
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
    }
    let meta = root.symlink_metadata()?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "expected private .mailops directory (0700)",
        ));
    }
    Ok(true)
}
pub struct Store {
    pub state: State,
    path: PathBuf,
    _lock: File,
}
impl Store {
    pub fn open(config: &Path) -> Io<Self> {
        Self::load(config, false)?.ok_or_else(|| io::Error::other("state unavailable"))
    }
    /// A selection preview must leave a fresh checkout untouched.
    pub fn preview(config: &Path) -> Io<Option<Self>> {
        Self::load(config, true)
    }
    fn load(config: &Path, preview: bool) -> Io<Option<Self>> {
        let config = fs::canonicalize(config)?;
        let root = config.parent().unwrap().join(".mailops");
        if !private_dir(&root, preview)? {
            return Ok(None);
        }
        let lock = File::open(&root)?;
        lock.try_lock()
            .map_err(|_| io::Error::other("state locked by another process"))?;
        let path = root.join(format!(
            "{}.json",
            config
                .file_name()
                .unwrap()
                .to_str()
                .ok_or_else(|| io::Error::other("invalid config filename"))?
        ));
        let state = if path.try_exists()? {
            let meta = path.symlink_metadata()?;
            if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::other("expected private state (0600)"));
            }
            serde_json::from_slice(&fs::read(&path)?)
                .map_err(|_| io::Error::other("invalid local state"))?
        } else {
            State::default()
        };
        Ok(Some(Self {
            state,
            path,
            _lock: lock,
        }))
    }
    pub fn check_ownership_change(&self, resource: &str) -> Io<()> {
        if self
            .state
            .journal
            .iter()
            .any(|entry| entry.action.resource == resource && entry.status == "uncertain")
        {
            return Err(io::Error::other(
                "inspect status and recover this resource before changing ownership",
            ));
        }
        Ok(())
    }

    /// Commit all validated bindings in one state replacement and invalidate saved plans once.
    pub fn replace_managed(&mut self, managed: Managed) -> Io<()> {
        if managed == self.state.managed {
            return Ok(());
        }
        self.state.managed = managed;

        self.state.ownership_revision = self
            .state
            .ownership_revision
            .checked_add(1)
            .ok_or_else(|| io::Error::other("ownership revision overflow"))?;
        self.flush()?;
        Ok(())
    }

    pub fn flush(&self) -> Io<()> {
        save(&self.path, &serde_json::to_vec_pretty(&self.state)?, true)
    }
}

#[derive(clap::Subcommand)]
pub enum StateCommand {
    /// Write a private snapshot to a new file.
    Backup { file: PathBuf },
    /// Restore a trusted backup only when the active state file is absent.
    Restore {
        file: PathBuf,
        #[arg(long)]
        yes: bool,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    version: u32,
    providers: mailops_core::provider::Map<mailops_core::Account>,
    state: State,
}

pub fn transfer(
    path: &Path,
    config: &mailops_core::Config,
    command: &StateCommand,
) -> Io<serde_json::Value> {
    if matches!(command, StateCommand::Restore { yes: false, .. }) {
        return Err(io::Error::other(
            "verify the backup and pass --yes to restore",
        ));
    }
    let store = Store::open(path)?;
    let (operation, state) = match command {
        StateCommand::Backup { file } => {
            if !store.path.is_file() {
                return Err(io::Error::other("no local state to back up"));
            }
            let backup = Backup {
                version: 1,
                providers: config.providers.clone(),
                state: store.state,
            };
            save(file, &serde_json::to_vec_pretty(&backup)?, false)?;
            ("backup", backup.state)
        }
        StateCommand::Restore { file, .. } => {
            if store.path.try_exists()? {
                return Err(io::Error::other(
                    "active state exists; restore into a fresh directory",
                ));
            }
            let meta = file.symlink_metadata()?;
            if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::other("expected private backup (0600)"));
            }
            let backup: Backup = serde_json::from_slice(&fs::read(file)?)
                .map_err(|_| io::Error::other("invalid MailOps backup"))?;
            if backup.version != 1 || backup.providers != config.providers {
                return Err(io::Error::other(
                    "backup version or provider settings mismatch",
                ));
            }
            let mut state = backup.state;
            // A restored copy must reject plans from the original timeline, including
            // those saved after the backup was taken.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?;
            let epoch = u64::try_from(now.as_nanos()).map_err(io::Error::other)?;
            state.ownership_revision = epoch.max(
                state
                    .ownership_revision
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("ownership revision overflow"))?,
            );
            save(&store.path, &serde_json::to_vec_pretty(&state)?, false)?;
            ("restore", state)
        }
    };
    Ok(
        serde_json::json!({"operation":operation,"managed":state.managed.len(),"journal_entries":state.journal.len(),"uncertain":state.journal.iter().filter(|e|e.status=="uncertain").count()}),
    )
}
