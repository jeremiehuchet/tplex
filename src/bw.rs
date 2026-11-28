//! Secrets stored in Bitwarden/Vaultwarden, read with `rbw`.
//!
//! A secret is referenced as `[folder/]entry[#field]`:
//! - `smtp` → `rbw get smtp` (the password)
//! - `services/smtp` → `rbw get --folder services smtp`
//! - `services/smtp#username` → `rbw get --folder services --field username smtp`
//! - `some/folder/smtp` → `rbw get --folder some/folder smtp` (nested folders)

use std::fmt;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub folder: Option<String>,
    pub entry: String,
    pub field: Option<String>,
}

impl Reference {
    /// Parses `[folder/]entry[#field]`.
    ///
    /// The first `#` separates the field and the last `/` before it separates the folder,
    /// so folders may be nested and names may contain spaces.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let (path, field) = match text.split_once('#') {
            Some((path, field)) => (path, Some(non_empty(field, "field", text)?)),
            None => (text, None),
        };
        let (folder, entry) = match path.rsplit_once('/') {
            Some((folder, entry)) => (Some(non_empty(folder, "folder", text)?), entry),
            None => (None, path),
        };
        Ok(Reference {
            folder,
            entry: non_empty(entry, "entry", text)?,
            field,
        })
    }

    /// Arguments of the `rbw` command printing this secret.
    pub fn rbw_args(&self) -> Vec<String> {
        let mut args = vec!["get".to_string()];
        if let Some(folder) = &self.folder {
            args.extend(["--folder".to_string(), folder.clone()]);
        }
        if let Some(field) = &self.field {
            args.extend(["--field".to_string(), field.clone()]);
        }
        args.push(self.entry.clone());
        args
    }
}

fn non_empty(value: &str, what: &str, reference: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("empty {what} in secret reference '{reference}'");
    }
    Ok(value.to_string())
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if let Some(folder) = &self.folder {
            write!(f, "{folder}/")?;
        }
        write!(f, "{}", self.entry)?;
        if let Some(field) = &self.field {
            write!(f, "#{field}")?;
        }
        Ok(())
    }
}

/// Where the values of the secrets come from.
pub trait SecretSource: Send + Sync {
    fn get(&self, reference: &Reference) -> Result<String>;
}

/// Reads secrets with the `rbw` command.
pub struct Rbw;

impl Rbw {
    /// Asks for the master password if the vault is locked.
    pub fn unlock() -> Result<()> {
        let unlocked = Command::new("rbw")
            .arg("unlocked")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("cannot run rbw, is it installed?")?;
        if !unlocked.success() && !Command::new("rbw").arg("unlock").status()?.success() {
            bail!("cannot unlock the rbw vault");
        }
        Ok(())
    }
}

impl SecretSource for Rbw {
    fn get(&self, reference: &Reference) -> Result<String> {
        let output = Command::new("rbw")
            .args(reference.rbw_args())
            .stderr(Stdio::inherit())
            .output()
            .context("cannot run rbw, is it installed?")?;
        if !output.status.success() {
            bail!("rbw cannot find secret '{reference}'");
        }
        let value = String::from_utf8(output.stdout)
            .with_context(|| format!("secret '{reference}' is not valid UTF-8"))?;
        Ok(value.strip_suffix('\n').unwrap_or(&value).to_string())
    }
}

/// Replaces every secret with `SECRET`, for dry runs.
pub struct Placeholder;

impl SecretSource for Placeholder {
    fn get(&self, _reference: &Reference) -> Result<String> {
        Ok("SECRET".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(reference: &str) -> Vec<String> {
        Reference::parse(reference).unwrap().rbw_args()
    }

    #[test]
    fn entry_only() {
        assert_eq!(args("smtp"), ["get", "smtp"]);
    }

    #[test]
    fn folder_and_entry() {
        assert_eq!(
            args("some/folder/entry-name"),
            ["get", "--folder", "some/folder", "entry-name"]
        );
    }

    #[test]
    fn folder_entry_and_field() {
        assert_eq!(
            args("some/folder/entry-name#attribute-name"),
            [
                "get",
                "--folder",
                "some/folder",
                "--field",
                "attribute-name",
                "entry-name"
            ]
        );
    }

    #[test]
    fn entry_and_field() {
        assert_eq!(args("smtp#notes"), ["get", "--field", "notes", "smtp"]);
    }

    #[test]
    fn spaces_in_names() {
        assert_eq!(
            args(" some/folder with spaces/in its name/entry name#attribute name "),
            [
                "get",
                "--folder",
                "some/folder with spaces/in its name",
                "--field",
                "attribute name",
                "entry name"
            ]
        );
    }

    #[test]
    fn folder_may_have_multiple_levels() {
        assert_eq!(args("a/b/c"), ["get", "--folder", "a/b", "c"]);
    }

    #[test]
    fn empty_parts_are_rejected() {
        for reference in [
            "",
            "folder/",
            "/entry-name",
            "entry-name#",
            "#attribute-name",
        ] {
            assert!(Reference::parse(reference).is_err(), "{reference:?}");
        }
    }

    #[test]
    fn display_round_trips() {
        for reference in [
            "entry-name",
            "some/folder/entry-name",
            "folder/entry name#attribute name",
            "some/folder/entry name#attribute name",
        ] {
            assert_eq!(Reference::parse(reference).unwrap().to_string(), reference);
        }
    }
}
