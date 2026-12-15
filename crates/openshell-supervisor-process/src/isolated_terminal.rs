// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-terminal Linux identity and home owned by the privileged supervisor.

use crate::process::{MAX_SANDBOX_UID, ProcessEnforcementMode, ResolvedProcessIdentity};
use anyhow::{Context, ensure};
use nix::unistd::{Gid, Uid, chown, geteuid};
use openshell_core::policy::{LandlockCompatibility, SandboxPolicy};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicU32, Ordering};
use tempfile::TempDir;
use tokio::sync::{Semaphore, SemaphorePermit};

const MAX_ACTIVE_TERMINALS: usize = 32;
const FIRST_TERMINAL_UID: u32 = MAX_SANDBOX_UID + 1;
const LAST_TERMINAL_UID: u32 = i32::MAX as u32;
static NEXT_UID: AtomicU32 = AtomicU32::new(FIRST_TERMINAL_UID);
static ACTIVE_TERMINALS: Semaphore = Semaphore::const_new(MAX_ACTIVE_TERMINALS);

pub(crate) struct IsolatedTerminal {
    uid: u32,
    home: PathBuf,
    startup_file: Option<PathBuf>,
    _directory: TempDir,
    _permit: SemaphorePermit<'static>,
}

impl IsolatedTerminal {
    pub(crate) fn create(
        mode: ProcessEnforcementMode,
        startup_data: &[u8],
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
        let uid = next_uid(&NEXT_UID)?;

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
        let home = directory.path().join("home");
        DirBuilder::new().mode(0o700).create(&home)?;
        fs::set_permissions(&home, Permissions::from_mode(0o700))?;
        let owner = (Some(Uid::from_raw(uid)), Some(Gid::from_raw(uid)));
        let startup_file = if startup_data.is_empty() {
            None
        } else {
            let path = home.join(".openshell-terminal-startup");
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
        chown(&home, owner.0, owner.1)?;
        Ok(Self {
            uid,
            home,
            startup_file,
            _directory: directory,
            _permit: permit,
        })
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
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
        policy.landlock.compatibility = LandlockCompatibility::HardRequirement;
        (
            policy,
            ResolvedProcessIdentity::new(Some(self.uid), Some(self.uid)),
        )
    }
}

fn next_uid(next: &AtomicU32) -> anyhow::Result<u32> {
    // Do not reuse an identity even if a descendant survived the original PTY.
    next.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |uid| {
        (uid <= LAST_TERMINAL_UID).then(|| uid + 1)
    })
    .map_err(|_| anyhow::anyhow!("isolated terminal identity range exhausted"))
}

/// Keeps a race-free reference to the shell for SSH channel teardown.
pub(crate) struct IsolatedTerminalChild(OwnedFd);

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

    #[test]
    fn identities_are_unique_and_outside_the_workload_policy_range() {
        let next = AtomicU32::new(FIRST_TERMINAL_UID);
        assert_eq!(next_uid(&next).unwrap(), MAX_SANDBOX_UID + 1);
        assert_eq!(next_uid(&next).unwrap(), MAX_SANDBOX_UID + 2);
    }

    #[test]
    fn allocation_stops_at_end_of_reserved_range() {
        let next = AtomicU32::new(LAST_TERMINAL_UID);
        assert_eq!(next_uid(&next).unwrap(), LAST_TERMINAL_UID);
        assert!(next_uid(&next).is_err());
        assert!(next_uid(&next).is_err());
    }
}
