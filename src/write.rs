//! Writing of the generated files.

use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use nix::unistd::{Gid, Group, Uid, User, chown};

use crate::extract::Owner;

/// Writes `content` to `target` with `mode`, owned by `owner` if given.
///
/// The content goes to a temporary file next to `target`, which is then renamed, so a
/// service never sees a partially written file.
pub fn write(target: &Path, content: &str, mode: u32, owner: Option<&Owner>) -> Result<()> {
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)
        .with_context(|| format!("cannot create directory {}", dir.display()))?;

    let tmp = temporary_path(target);
    let result = write_tmp(&tmp, content, mode, owner)
        .and_then(|()| fs::rename(&tmp, target).context("cannot rename the temporary file"));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.with_context(|| format!("cannot write {}", target.display()))
}

fn temporary_path(target: &Path) -> PathBuf {
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    target.with_file_name(format!(".{name}.tplex-tmp"))
}

fn write_tmp(tmp: &Path, content: &str, mode: u32, owner: Option<&Owner>) -> Result<()> {
    let _ = fs::remove_file(tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode & 0o700) // nobody else can read it until the final mode is set
        .open(tmp)?;
    file.write_all(content.as_bytes())?;
    if let Some(owner) = owner {
        let (uid, gid) = resolve(owner)?;
        chown(tmp, Some(uid), Some(gid)).with_context(|| {
            format!(
                "cannot change owner to {} (missing permissions?)",
                owner.user
            )
        })?;
    }
    // set after chown, which may clear setuid/setgid bits, and independently of the umask
    fs::set_permissions(tmp, Permissions::from_mode(mode))?;
    Ok(())
}

/// The uid and gid of `owner`: without a group, the primary group of the user.
pub fn resolve(owner: &Owner) -> Result<(Uid, Gid)> {
    let user =
        User::from_name(&owner.user)?.ok_or_else(|| anyhow!("unknown user '{}'", owner.user))?;
    let group = match &owner.group {
        Some(name) => {
            Group::from_name(name)?
                .ok_or_else(|| anyhow!("unknown group '{name}'"))?
                .gid
        }
        None => user.gid,
    };
    Ok((user.uid, group))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn creates_parent_directories_with_mode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a/b/env");
        write(&target, "A=1\n", 0o640, None).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "A=1\n");
        assert_eq!(mode(&target), 0o640);
    }

    #[test]
    fn replaces_existing_file_and_its_mode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("env");
        fs::write(&target, "old content that is longer\n").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();

        write(&target, "new\n", 0o600, None).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "new\n");
        assert_eq!(mode(&target), 0o600);
        assert!(!temporary_path(&target).exists());
    }

    #[test]
    fn current_user_as_owner() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("env");
        let me = User::from_uid(Uid::current()).unwrap().unwrap();
        let owner = Owner {
            user: me.name,
            group: None,
        };
        write(&target, "A=1\n", 0o600, Some(&owner)).unwrap();
        let metadata = fs::metadata(&target).unwrap();
        assert_eq!(metadata.uid(), me.uid.as_raw());
        // no group given: the primary group of the user
        assert_eq!(metadata.gid(), me.gid.as_raw());
    }

    #[test]
    fn unknown_owner_is_an_error_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("env");
        let owner = Owner {
            user: "no-such-user-tplex".into(),
            group: None,
        };
        let error = write(&target, "A=1\n", 0o600, Some(&owner)).unwrap_err();
        assert!(
            format!("{error:#}").contains("unknown user 'no-such-user-tplex'"),
            "{error:#}"
        );
        assert!(!target.exists());
        assert!(!temporary_path(&target).exists());
    }
}
