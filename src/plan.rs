//! What tplex is about to do: where each template goes and what changes.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nix::unistd::{Gid, Uid};

use crate::extract::Template;

/// The `-o/--output` option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// `-o dir/`: generated paths are prefixed with this directory.
    Prefix(PathBuf),
    /// `-o file`: the single template found is written to this file.
    File(PathBuf),
}

impl Output {
    /// A path ending with `/` or an existing directory is a prefix, anything else is a file.
    pub fn new(path: PathBuf) -> Self {
        if path.as_os_str().as_bytes().ends_with(b"/") || path.is_dir() {
            Output::Prefix(path)
        } else {
            Output::File(path)
        }
    }
}

/// Computes where each template is written.
pub fn targets(templates: &[Template], output: Option<&Output>) -> Result<Vec<PathBuf>> {
    if let Some(Output::File(file)) = output
        && templates.len() != 1
    {
        bail!(
            "-o {} is a file but {} templates were found, use a directory (ending with /) instead",
            file.display(),
            templates.len()
        );
    }

    let targets: Vec<PathBuf> = templates
        .iter()
        .map(|template| match output {
            None => template.path.clone(),
            Some(Output::File(file)) => file.clone(),
            Some(Output::Prefix(dir)) => {
                dir.join(template.path.strip_prefix("/").unwrap_or(&template.path))
            }
        })
        .collect();

    let mut seen: HashMap<&PathBuf, &Template> = HashMap::new();
    for (target, template) in targets.iter().zip(templates) {
        if let Some(first) = seen.insert(target, template) {
            bail!(
                "{} is generated twice: by {} and {}",
                target.display(),
                first.origin(),
                template.origin()
            );
        }
    }
    Ok(targets)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Create,
    Update,
    Unchanged,
    /// Dry run on an existing file: secrets are unknown, so contents can't be compared.
    MaybeUpdate,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Change::Create => "create",
            Change::Update => "update",
            Change::Unchanged => "unchanged",
            Change::MaybeUpdate => "maybe update",
        }
    }

    pub fn writes(self) -> bool {
        matches!(self, Change::Create | Change::Update)
    }
}

/// Compares the rendered `content` (`None` for a dry run), the `mode` and the `owner`
/// (uid and gid, `None` when any owner will do) with the existing `target` file.
pub fn change(
    target: &Path,
    content: Option<&str>,
    mode: u32,
    owner: Option<(Uid, Gid)>,
) -> Result<Change> {
    let current = match fs::read(target) {
        Ok(current) => current,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Change::Create),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "cannot read {} to compare it (missing permissions?)",
                    target.display()
                )
            });
        }
    };
    let Some(content) = content else {
        return Ok(Change::MaybeUpdate);
    };
    let metadata = fs::metadata(target)?;
    let same_mode = metadata.permissions().mode() & 0o7777 == mode;
    let same_owner = owner
        .is_none_or(|(uid, gid)| metadata.uid() == uid.as_raw() && metadata.gid() == gid.as_raw());
    if current == content.as_bytes() && same_mode && same_owner {
        Ok(Change::Unchanged)
    } else {
        Ok(Change::Update)
    }
}

/// One line per file: `<change>  <target>  (<origin>)`.
pub fn report(changes: &[(Change, &Path, &Template)]) -> String {
    changes
        .iter()
        .map(|(change, target, template)| {
            format!(
                "{:<13}{}  ({})\n",
                change.label(),
                target.display(),
                template.origin()
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;

    use super::*;
    use crate::extract::extract;

    fn templates(paths: &[&str]) -> Vec<Template> {
        let content: String = paths.iter().map(|p| format!("# file:{p}\n# x\n")).collect();
        extract("config.nix", &content).unwrap()
    }

    #[test]
    fn output_kind() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Output::new("out/".into()), Output::Prefix("out/".into()));
        assert_eq!(
            Output::new(dir.path().into()),
            Output::Prefix(dir.path().into())
        );
        assert_eq!(
            Output::new("out/env".into()),
            Output::File("out/env".into())
        );
    }

    #[test]
    fn targets_without_output() {
        let templates = templates(&["/var/a", "/var/b"]);
        assert_eq!(
            targets(&templates, None).unwrap(),
            [PathBuf::from("/var/a"), "/var/b".into()]
        );
    }

    #[test]
    fn targets_with_prefix() {
        let templates = templates(&["/var/lib/secrets/a"]);
        let output = Output::Prefix("out/".into());
        assert_eq!(
            targets(&templates, Some(&output)).unwrap(),
            [PathBuf::from("out/var/lib/secrets/a")]
        );
    }

    #[test]
    fn targets_with_single_file() {
        let output = Output::File("out/env".into());
        assert_eq!(
            targets(&templates(&["/var/a"]), Some(&output)).unwrap(),
            [PathBuf::from("out/env")]
        );
        let error = targets(&templates(&["/var/a", "/var/b"]), Some(&output)).unwrap_err();
        assert!(
            error.to_string().contains("2 templates were found"),
            "{error}"
        );
    }

    #[test]
    fn duplicated_targets_are_rejected() {
        let error = targets(&templates(&["/var/a", "/var/a"]), None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "/var/a is generated twice: by config.nix:1 and config.nix:3"
        );
    }

    #[test]
    fn changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("env");

        let change = |content, mode| change(&file, content, mode, None).unwrap();

        assert_eq!(change(Some("A=1\n"), 0o600), Change::Create);
        assert_eq!(change(None, 0o600), Change::Create);

        fs::write(&file, "A=1\n").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(change(Some("A=1\n"), 0o600), Change::Unchanged);
        assert_eq!(change(Some("A=2\n"), 0o600), Change::Update);
        assert_eq!(change(Some("A=1\n"), 0o400), Change::Update);
        assert_eq!(change(None, 0o600), Change::MaybeUpdate);
    }

    #[test]
    fn owner_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("env");
        fs::write(&file, "A=1\n").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
        let (uid, gid) = (Uid::current(), Gid::current());
        let other_uid = Uid::from_raw(uid.as_raw() + 1);
        let other_gid = Gid::from_raw(gid.as_raw() + 1);
        let change = |owner| change(&file, Some("A=1\n"), 0o600, Some(owner)).unwrap();

        assert_eq!(change((uid, gid)), Change::Unchanged);
        assert_eq!(change((other_uid, gid)), Change::Update);
        assert_eq!(change((uid, other_gid)), Change::Update);
    }

    #[test]
    fn report_lists_every_file() {
        let templates = templates(&["/a", "/b"]);
        let report = report(&[
            (Change::Create, Path::new("/a"), &templates[0]),
            (Change::Unchanged, Path::new("/b"), &templates[1]),
        ]);
        assert_eq!(
            report,
            "create       /a  (config.nix:1)\nunchanged    /b  (config.nix:3)\n"
        );
    }
}
