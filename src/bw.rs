//! Secrets stored in Bitwarden/Vaultwarden, read with `rbw`.
//!
//! A secret is referenced as `[folder/]entry[#field]`:
//! - `smtp` → `rbw get smtp` (the password)
//! - `services/smtp` → `rbw get --folder services smtp`
//! - `services/smtp#username` → `rbw get --folder services --field username smtp`
//! - `some/folder/smtp` → `rbw get --folder some/folder smtp` (nested folders)
//! - `services/a\/b#c/d` → `rbw get --folder services --field c/d a/b`
//!   (`\` escapes a `/`, `#` or `\` in a name; inside a jinja string literal, write `\\/`)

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
    /// so folders may be nested, names may contain spaces and fields may contain `/`.
    ///
    /// `\` escapes the next character: `\/` and `\#` are part of a name, `\\` is a `\`.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let (hash, slash) = separators(text);
        let (path, field) = match hash {
            Some(i) => (&text[..i], Some(part(&text[i + 1..], "field", text)?)),
            None => (text, None),
        };
        let (folder, entry) = match slash {
            Some(i) => (Some(part(&path[..i], "folder", text)?), &path[i + 1..]),
            None => (None, path),
        };
        Ok(Reference {
            folder,
            entry: part(entry, "entry", text)?,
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

/// Byte positions of the first unescaped `#` and of the last unescaped `/` before it.
fn separators(text: &str) -> (Option<usize>, Option<usize>) {
    let mut slash = None;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '#' => return (Some(i), slash),
            '/' => slash = Some(i),
            _ => {}
        }
    }
    (None, slash)
}

/// Unescapes a trimmed, non-empty part of `reference`.
fn part(value: &str, what: &str, reference: &str) -> Result<String> {
    let mut unescaped = String::new();
    let mut chars = value.trim().chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let Some(next) = chars.next() else {
                bail!("trailing '\\' in secret reference '{reference}'");
            };
            unescaped.push(next);
        } else {
            unescaped.push(c);
        }
    }
    if unescaped.is_empty() {
        bail!("empty {what} in secret reference '{reference}'");
    }
    Ok(unescaped)
}

/// Prefixes `\` and each of `special` with a `\`.
fn escape(value: &str, special: &[char]) -> String {
    let mut escaped = String::new();
    for c in value.chars() {
        if c == '\\' || special.contains(&c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if let Some(folder) = &self.folder {
            write!(f, "{}/", escape(folder, &['#']))?;
        }
        write!(f, "{}", escape(&self.entry, &['/', '#']))?;
        if let Some(field) = &self.field {
            write!(f, "#{}", escape(field, &[]))?;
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
            r"some/folder/entry\/name#attribute/name",
            r"folder/entry\#name",
            r"folder/entry\\name#attribute\\name",
        ] {
            assert_eq!(Reference::parse(reference).unwrap().to_string(), reference);
        }
    }

    #[test]
    fn entry_with_slash() {
        assert_eq!(
            args(r"some/folder/entry\/name"),
            ["get", "--folder", "some/folder", "entry/name"]
        );
        assert_eq!(args(r"entry\/name"), ["get", "entry/name"]);
    }

    #[test]
    fn field_with_slash() {
        assert_eq!(
            args("some/folder/entry-name#attribute/name"),
            [
                "get",
                "--folder",
                "some/folder",
                "--field",
                "attribute/name",
                "entry-name"
            ]
        );
    }

    #[test]
    fn entry_and_field_with_slashes() {
        assert_eq!(
            args(r"some/folder/entry\/name#attribute/name"),
            [
                "get",
                "--folder",
                "some/folder",
                "--field",
                "attribute/name",
                "entry/name"
            ]
        );
    }

    #[test]
    fn escaped_hash_and_backslash() {
        assert_eq!(
            args(r"folder/entry\#name"),
            ["get", "--folder", "folder", "entry#name"]
        );
        assert_eq!(
            args(r"folder/entry\\name"),
            ["get", "--folder", "folder", r"entry\name"]
        );
        // an escaped backslash does not escape the separator after it
        assert_eq!(
            args(r"folder\\/entry-name"),
            ["get", "--folder", r"folder\", "entry-name"]
        );
    }

    #[test]
    fn trailing_backslash_is_rejected() {
        for reference in [r"entry-name\", r"entry-name#attribute\"] {
            let error = Reference::parse(reference).unwrap_err();
            assert!(error.to_string().contains("trailing"), "{error}");
        }
    }
}
