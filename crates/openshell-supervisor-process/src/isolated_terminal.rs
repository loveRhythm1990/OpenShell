// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-terminal Linux identity and home owned by the privileged supervisor.

use crate::process::{MAX_SANDBOX_UID, ProcessEnforcementMode, ResolvedProcessIdentity};
use anyhow::{Context, ensure};
use nix::unistd::{Gid, Uid, chown, geteuid};
use openshell_core::policy::{LandlockCompatibility, SandboxPolicy};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use std::collections::{HashMap, HashSet};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use tempfile::TempDir;
use tokio::sync::{Semaphore, SemaphorePermit};

const MAX_ACTIVE_TERMINALS: usize = 32;
const FIRST_TEMPORARY_UID: u32 = MAX_SANDBOX_UID + 1;
// A temporary session can start before a replacement pod acquires the PVC
// lock. Its UID must never alias a personal account, even across restarts.
const LAST_PERSONAL_UID: u32 = i32::MAX as u32;
const FIRST_PERSONAL_UID: u32 = FIRST_TEMPORARY_UID.midpoint(LAST_PERSONAL_UID);
const LAST_TEMPORARY_UID: u32 = FIRST_PERSONAL_UID - 1;
static NEXT_TEMPORARY_UID: AtomicU32 = AtomicU32::new(FIRST_TEMPORARY_UID);
static ACTIVE_TERMINALS: Semaphore = Semaphore::const_new(MAX_ACTIVE_TERMINALS);
static PERSONAL_HOMES: Mutex<Option<PersonalHomes>> = Mutex::new(None);

pub fn prepare_personal_homes() {
    let result = PERSONAL_HOMES
        .lock()
        .map_err(|_| anyhow::anyhow!("terminal home allocation interrupted"))
        .and_then(|mut homes| open_personal_homes(&mut homes));
    if let Err(error) = result {
        tracing::warn!(%error, "Personal terminal homes unavailable");
    }
}

fn open_personal_homes(homes: &mut Option<PersonalHomes>) -> anyhow::Result<()> {
    let root = Path::new(openshell_core::ISOLATED_TERMINAL_HOME_MOUNT);
    if homes.is_none() && root.try_exists()? {
        *homes = Some(PersonalHomes::open(root, Path::new("/etc/passwd"))?);
    }
    Ok(())
}

struct PersonalHomes {
    root: PathBuf,
    passwd: PathBuf,
    owners: HashMap<String, u32>,
    next_personal_uid: u32,
    volume_lock: fs::File,
}

impl Drop for PersonalHomes {
    fn drop(&mut self) {
        let _ = self.volume_lock.unlock();
    }
}

impl PersonalHomes {
    fn open(root: &Path, passwd: &Path) -> anyhow::Result<Self> {
        let meta = fs::symlink_metadata(root)?;
        ensure!(
            meta.is_dir() && meta.uid() == 0,
            "invalid terminal home volume owner"
        );
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join(".lock"))?;
        let info = lock.metadata()?;
        ensure!(
            info.is_file() && info.uid() == 0,
            "invalid terminal home volume lock"
        );
        // An older pod can still be terminating when its replacement starts.
        // Only one supervisor may assign Linux identities on the PVC.
        lock.try_lock()
            .context("terminal home volume is already in use")?;
        // Lock out workload processes before inspecting the volume. The mode
        // marker detects storage that rewrites permissions during reattachment.
        fs::set_permissions(root, Permissions::from_mode(0o700))?;
        let marker = fs::symlink_metadata(root.join(".permissions"))?;
        ensure!(
            marker.is_file()
                && marker.uid() == 0
                && marker.gid() == 0
                && marker.mode() & 0o777 == 0o400,
            "terminal home volume changed file permissions"
        );
        let mut next_personal_uid = FIRST_PERSONAL_UID;
        let mut owners = HashMap::new();
        let mut uids = HashSet::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let key = name.to_str().context("invalid terminal home name")?;
            if key == ".permissions" || key == ".lock" || key.starts_with(".creating-") {
                continue;
            }
            ensure!(
                key.len() == 2 * openshell_core::ISOLATED_TERMINAL_HOME_KEY_BYTES
                    && key.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "invalid terminal home name"
            );
            let owner = fs::symlink_metadata(entry.path())?;
            let uid = owner.gid();
            ensure!(
                owner.is_dir()
                    && owner.uid() == 0
                    && owner.mode() & 0o777 == 0o710
                    && (FIRST_PERSONAL_UID..=LAST_PERSONAL_UID).contains(&uid)
                    && uids.insert(uid),
                "invalid terminal home ownership"
            );
            let home = fs::symlink_metadata(entry.path().join("home"))?;
            ensure!(home.is_dir() && home.uid() == uid, "invalid personal home");
            next_personal_uid = next_personal_uid.max(uid + 1);
            owners.insert(key.to_owned(), uid);
        }
        fs::set_permissions(root, Permissions::from_mode(0o711))?;
        Ok(Self {
            root: root.to_owned(),
            passwd: passwd.to_owned(),
            owners,
            next_personal_uid,
            volume_lock: lock,
        })
    }

    fn resolve(
        &mut self,
        key: &[u8; openshell_core::ISOLATED_TERMINAL_HOME_KEY_BYTES],
    ) -> anyhow::Result<(u32, PathBuf, String)> {
        let key = hex::encode(key);
        let account = self.root.join(&key);
        let uid = if let Some(&uid) = self.owners.get(&key) {
            uid
        } else {
            let uid = self.next_personal_uid;
            ensure!(
                uid <= LAST_PERSONAL_UID,
                "personal identity range exhausted"
            );
            let stage = tempfile::Builder::new()
                .prefix(".creating-")
                .tempdir_in(&self.root)?;
            let home = stage.path().join("home");
            DirBuilder::new().mode(0o700).create(&home)?;
            chown(&home, Some(Uid::from_raw(uid)), Some(Gid::from_raw(uid)))?;
            // The wrapper is root-owned and traversable only by the
            // personal group, even if its user widens the HOME mode.
            chown(stage.path(), None, Some(Gid::from_raw(uid)))?;
            fs::set_permissions(stage.path(), Permissions::from_mode(0o710))?;
            fs::File::open(stage.path())?.sync_all()?;
            fs::rename(stage.path(), &account)?;
            self.next_personal_uid = uid + 1;
            self.owners.insert(key, uid);
            fs::File::open(&self.root)?.sync_all()?;
            uid
        };
        let home = account.join("home");
        let user = register_personal_user(uid, &home, &self.passwd)?;
        Ok((uid, home, user))
    }
}

fn register_personal_user(uid: u32, home: &Path, passwd: &Path) -> anyhow::Result<String> {
    let name = format!("openshell-terminal-{uid}");
    let record = format!("{name}:*:{uid}:{uid}::{}:/bin/bash", home.display());
    let info = fs::symlink_metadata(passwd)?;
    ensure!(
        info.is_file() && info.uid() == 0 && info.mode() & 0o022 == 0,
        "invalid sandbox passwd file"
    );
    let content = fs::read_to_string(passwd)?;
    for line in content.lines() {
        let mut fields = line.split(':');
        let existing_name = fields.next();
        let existing_uid = fields.nth(1).and_then(|value| value.parse::<u32>().ok());
        if existing_name == Some(&name) || existing_uid == Some(uid) {
            ensure!(
                line == record,
                "terminal user conflicts with an image account"
            );
            return Ok(name);
        }
    }
    let mut file = OpenOptions::new().append(true).open(passwd)?;
    let separator = if content.is_empty() || content.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    file.write_all(format!("{separator}{record}\n").as_bytes())?;
    Ok(name)
}

pub struct IsolatedTerminal {
    uid: u32,
    user: String,
    home: PathBuf,
    persistent: bool,
    startup_file: Option<PathBuf>,
    _directory: TempDir,
    _permit: SemaphorePermit<'static>,
}

impl IsolatedTerminal {
    pub(crate) fn create(
        mode: ProcessEnforcementMode,
        startup_data: &[u8],
        home_key: Option<&[u8; openshell_core::ISOLATED_TERMINAL_HOME_KEY_BYTES]>,
    ) -> anyhow::Result<Self> {
        ensure!(
            mode.uses_privileged_process_setup()
                && mode.enforces_child_sandbox()
                && geteuid().is_root(),
            "isolated terminal requires a privileged Linux supervisor"
        );
        let permit = ACTIVE_TERMINALS
            .try_acquire()
            .context("isolated terminal limit reached")?;
        // The parent is root-owned and its entry cannot be renamed by any shell.
        let base = Path::new("/run");
        let root = fs::symlink_metadata(base).context("inspect isolated terminal base")?;
        ensure!(
            root.is_dir() && root.uid() == 0 && root.mode() & 0o022 == 0,
            "isolated terminal base must be a root-owned non-writable directory"
        );
        let directory = tempfile::Builder::new()
            .prefix("openshell-terminal-")
            .tempdir_in(base)
            .context("create isolated terminal directory")?;
        fs::set_permissions(directory.path(), Permissions::from_mode(0o711))?;
        let personal_home = if mode == ProcessEnforcementMode::PrivilegedSidecar
            && let Some(key) = home_key
        {
            let mut homes = PERSONAL_HOMES
                .lock()
                .map_err(|_| anyhow::anyhow!("terminal home allocation interrupted"))?;
            // A replacement can retry when the preceding pod releases its lock.
            open_personal_homes(&mut homes).context("personal terminal home is unavailable")?;
            homes.as_mut().map(|homes| homes.resolve(key)).transpose()?
        } else {
            None
        };
        let persistent = personal_home.is_some();
        let (uid, home, user) = if let Some(personal_home) = personal_home {
            personal_home
        } else {
            let uid = next_temporary_uid(&NEXT_TEMPORARY_UID)?;
            let home = directory.path().join("home");
            DirBuilder::new().mode(0o700).create(&home)?;
            chown(&home, Some(Uid::from_raw(uid)), Some(Gid::from_raw(uid)))?;
            (uid, home, uid.to_string())
        };
        let owner = (Some(Uid::from_raw(uid)), Some(Gid::from_raw(uid)));
        let startup_file = if startup_data.is_empty() {
            None
        } else {
            let path = if persistent {
                directory.path().join("startup")
            } else {
                home.join(".openshell-terminal-startup")
            };
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?;
            file.set_permissions(Permissions::from_mode(0o600))?;
            file.write_all(startup_data)?;
            chown(&path, owner.0, owner.1)?;
            Some(path)
        };
        Ok(Self {
            uid,
            user,
            home,
            persistent,
            startup_file,
            _directory: directory,
            _permit: permit,
        })
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    pub(crate) fn user(&self) -> &str {
        &self.user
    }

    pub(crate) fn is_persistent(&self) -> bool {
        self.persistent
    }

    pub(crate) fn startup_file(&self) -> Option<&Path> {
        self.startup_file.as_deref()
    }

    pub(crate) fn process_policy(
        &self,
        policy: &SandboxPolicy,
    ) -> (SandboxPolicy, ResolvedProcessIdentity) {
        let mut policy = policy.clone();
        let id = self.uid.to_string();
        policy.process.run_as_user = Some(id.clone());
        policy.process.run_as_group = Some(id);
        policy.filesystem.read_write.push(self.home.clone());
        if self.persistent
            && let Some(path) = &self.startup_file
        {
            policy.filesystem.read_only.push(path.clone());
        }
        policy.landlock.compatibility = LandlockCompatibility::HardRequirement;
        (
            policy,
            ResolvedProcessIdentity::new(Some(self.uid), Some(self.uid)),
        )
    }
}

fn next_temporary_uid(next: &AtomicU32) -> anyhow::Result<u32> {
    // Do not reuse an identity even if a descendant survived the original PTY.
    next.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |uid| {
        (uid <= LAST_TEMPORARY_UID).then(|| uid + 1)
    })
    .map_err(|_| anyhow::anyhow!("isolated terminal identity range exhausted"))
}

/// Keeps a race-free reference to the shell for SSH channel teardown.
pub struct IsolatedTerminalChild(OwnedFd);

impl IsolatedTerminalChild {
    pub(crate) fn track(child: &mut Child) -> anyhow::Result<Self> {
        match pidfd_open(Pid::from_child(child), PidfdFlags::empty()) {
            Ok(fd) => Ok(Self(fd)),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(err).context("track isolated terminal shell")
            }
        }
    }
}

impl Drop for IsolatedTerminalChild {
    fn drop(&mut self) {
        let _ = pidfd_send_signal(&self.0, Signal::KILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    #[test]
    fn personal_home_survives_reopening_and_remains_private() {
        if !geteuid().is_root() {
            return;
        }
        let fixture = tempfile::tempdir().unwrap();
        fs::set_permissions(fixture.path(), Permissions::from_mode(0o755)).unwrap();
        let root = fixture.path().join("homes");
        fs::create_dir(&root).unwrap();
        fs::File::create(root.join(".permissions"))
            .unwrap()
            .set_permissions(Permissions::from_mode(0o400))
            .unwrap();
        let passwd = fixture.path().join("passwd");
        fs::write(&passwd, "sandbox:*:1000:1000::/sandbox:/bin/bash\n").unwrap();
        let owner_key = [1; openshell_core::ISOLATED_TERMINAL_HOME_KEY_BYTES];
        let other_key = [2; openshell_core::ISOLATED_TERMINAL_HOME_KEY_BYTES];
        let mut homes = PersonalHomes::open(&root, &passwd).unwrap();
        let (uid, home, name) = homes.resolve(&owner_key).unwrap();
        let (other_uid, _, _) = homes.resolve(&other_key).unwrap();
        // The replacement supervisor can accept a legacy session before it
        // obtains the PVC lock and discovers the previous users.
        let replacement = AtomicU32::new(FIRST_TEMPORARY_UID);
        assert!(PersonalHomes::open(&root, &passwd).is_err());
        let temporary = next_temporary_uid(&replacement).unwrap();
        assert_ne!(temporary, uid, "temporary session reused a personal UID");
        let config = home.join(".gitconfig");
        fs::write(&config, "personal-settings").unwrap();
        fs::set_permissions(&home, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&config, Permissions::from_mode(0o644)).unwrap();
        drop(homes);
        fs::write(&passwd, "sandbox:*:1000:1000::/sandbox:/bin/bash\n").unwrap();
        let mut homes = PersonalHomes::open(&root, &passwd).unwrap();
        assert_eq!(homes.resolve(&owner_key).unwrap(), (uid, home, name));
        let read = |uid| {
            Command::new("cat")
                .arg(&config)
                .uid(uid)
                .gid(uid)
                .output()
                .unwrap()
        };
        assert_eq!(read(uid).stdout, b"personal-settings");
        assert!(!read(other_uid).status.success());
        assert!(!read(temporary).status.success());
        let (new_uid, _, _) = homes
            .resolve(&[3; openshell_core::ISOLATED_TERMINAL_HOME_KEY_BYTES])
            .unwrap();
        assert_ne!(new_uid, other_uid);
        assert!(!read(new_uid).status.success());
        assert!(!read(1000).status.success());
        drop(homes);

        fs::set_permissions(root.join(".permissions"), Permissions::from_mode(0o460)).unwrap();
        assert!(PersonalHomes::open(&root, &passwd).is_err());
        assert!(!read(uid).status.success());
    }

    #[test]
    fn identities_are_unique_and_outside_the_workload_policy_range() {
        let next = AtomicU32::new(FIRST_TEMPORARY_UID);
        assert_eq!(next_temporary_uid(&next).unwrap(), MAX_SANDBOX_UID + 1);
        assert_eq!(next_temporary_uid(&next).unwrap(), MAX_SANDBOX_UID + 2);
    }

    #[test]
    fn allocation_stops_at_end_of_reserved_range() {
        let next = AtomicU32::new(LAST_TEMPORARY_UID);
        assert_eq!(next_temporary_uid(&next).unwrap(), LAST_TEMPORARY_UID);
        assert!(next_temporary_uid(&next).is_err());
        assert!(next_temporary_uid(&next).is_err());
    }
}
