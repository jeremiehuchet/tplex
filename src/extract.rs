//! Extraction of the templates written in comments.
//!
//! ```sh
//! echo "A script could contain a template in a comment"
//! # file:/var/lib/postgres/env owner=postgres mode=0400
//! # SOME_SECRET={{ bw("services/secret") }}
//! echo "and it could continue its task"
//! ```
//!
//! A template starts with a `# file:<path> [options]` header. The comment lines that follow
//! are its body. It ends at the first non-comment line or at the next header.

use std::path::PathBuf;
use std::sync::LazyLock;

use anyhow::{Result, bail};
use regex::Regex;

static HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*#\s*file:(?<path>\S+)(?<options>.*)$").unwrap());
static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*# ?(?<text>.*)$").unwrap());

pub const DEFAULT_MODE: u32 = 0o600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub user: String,
    pub group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// File the template was found in.
    pub source: PathBuf,
    /// Line of the `# file:` header (1-based).
    pub line: usize,
    /// Path of the file to generate.
    pub path: PathBuf,
    pub owner: Option<Owner>,
    pub mode: u32,
    /// Template body, one line per comment line, each ending with `\n`.
    pub body: String,
}

impl Template {
    /// `source:line`, to tell the user where a template comes from.
    pub fn origin(&self) -> String {
        format!("{}:{}", self.source.display(), self.line)
    }
}

/// Finds every template of `content`, read from the `source` file.
pub fn extract(source: impl Into<PathBuf>, content: &str) -> Result<Vec<Template>> {
    let source = source.into();
    let mut templates = Vec::new();
    let mut current: Option<Template> = None;

    for (index, line) in content.lines().enumerate() {
        let line_number = index + 1;
        if let Some(header) = HEADER.captures(line) {
            templates.extend(current.take());
            let at = || format!("{}:{line_number}", source.display());
            let path = PathBuf::from(&header["path"]);
            if !path.is_absolute() {
                bail!(
                    "{}: template path must be absolute: {}",
                    at(),
                    path.display()
                );
            }
            let (owner, mode) = parse_options(&header["options"]).map_err(|e| e.context(at()))?;
            current = Some(Template {
                source: source.clone(),
                line: line_number,
                path,
                owner,
                mode,
                body: String::new(),
            });
        } else if let Some(template) = current.as_mut() {
            match COMMENT.captures(line) {
                Some(comment) => {
                    template.body.push_str(&comment["text"]);
                    template.body.push('\n');
                }
                None => templates.extend(current.take()),
            }
        }
    }
    templates.extend(current);
    Ok(templates)
}

/// Parses `owner=<user>[:<group>] mode=<octal>`.
fn parse_options(options: &str) -> Result<(Option<Owner>, u32)> {
    let mut owner = None;
    let mut mode = DEFAULT_MODE;
    for option in options.split_whitespace() {
        match option.split_once('=') {
            Some(("owner", value)) => owner = Some(parse_owner(value)?),
            Some(("mode", value)) => mode = parse_mode(value)?,
            _ => {
                bail!("unknown option '{option}', expected owner=<user>[:<group>] or mode=<octal>")
            }
        }
    }
    Ok((owner, mode))
}

fn parse_owner(value: &str) -> Result<Owner> {
    let (user, group) = match value.split_once(':') {
        Some((user, group)) => (user, Some(group)),
        None => (value, None),
    };
    if user.is_empty() || group == Some("") {
        bail!("invalid owner '{value}', expected <user>[:<group>]");
    }
    Ok(Owner {
        user: user.to_string(),
        group: group.map(str::to_string),
    })
}

fn parse_mode(value: &str) -> Result<u32> {
    match u32::from_str_radix(value, 8) {
        Ok(mode) if mode <= 0o7777 => Ok(mode),
        _ => bail!("invalid mode '{value}', expected an octal mode like 0600"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_ok(content: &str) -> Vec<Template> {
        extract("config.nix", content).unwrap()
    }

    fn extract_err(content: &str) -> String {
        format!("{:#}", extract("config.nix", content).unwrap_err())
    }

    #[test]
    fn simple_template() {
        let templates = extract_ok(
            r#"
  services.foo = {
    # file:/var/lib/secrets/foo/env
    # A={{ bw("smtp") }}
    #
    #   indented
    environmentFile = "/var/lib/secrets/foo/env";
  };
"#,
        );
        assert_eq!(
            templates,
            [Template {
                source: "config.nix".into(),
                line: 3,
                path: "/var/lib/secrets/foo/env".into(),
                owner: None,
                mode: 0o600,
                body: "A={{ bw(\"smtp\") }}\n\n  indented\n".into(),
            }]
        );
        assert_eq!(templates[0].origin(), "config.nix:3");
    }

    #[test]
    fn options() {
        let templates = extract_ok(
            "# file:/a owner=postgres mode=0400\n# x\n# file:/b owner=foo:bar\n# y\n",
        );
        assert_eq!(templates[0].mode, 0o400);
        assert_eq!(
            templates[0].owner,
            Some(Owner {
                user: "postgres".into(),
                group: None
            })
        );
        assert_eq!(
            templates[1].owner,
            Some(Owner {
                user: "foo".into(),
                group: Some("bar".into())
            })
        );
        assert_eq!(templates[1].mode, DEFAULT_MODE);
    }

    #[test]
    fn adjacent_headers_start_a_new_template() {
        let templates = extract_ok("# file:/a\n# one\n#file:/b\n# two\n");
        let bodies: Vec<_> = templates
            .iter()
            .map(|t| (t.line, t.body.as_str()))
            .collect();
        assert_eq!(bodies, [(1, "one\n"), (3, "two\n")]);
    }

    #[test]
    fn template_ends_at_first_non_comment_line() {
        let templates = extract_ok("# file:/a\n# kept\nfoo = 1;\n# not kept\n");
        assert_eq!(templates[0].body, "kept\n");
    }

    #[test]
    fn template_at_end_of_file_without_newline() {
        let templates = extract_ok("# file:/a\n# last");
        assert_eq!(templates[0].body, "last\n");
    }

    #[test]
    fn comments_and_jinja_outside_templates_are_ignored() {
        let templates = extract_ok(
            r#"
  # some comment {{ bw("nope") }}
  value_template = "{{ value_json.state }}";
"#,
        );
        assert!(templates.is_empty());
    }

    #[test]
    fn invalid_headers_are_rejected_with_their_location() {
        assert_eq!(
            extract_err("\n# file:relative/path\n"),
            "config.nix:2: template path must be absolute: relative/path"
        );
        assert_eq!(
            extract_err("# file:/a mode=999\n"),
            "config.nix:1: invalid mode '999', expected an octal mode like 0600"
        );
        assert!(extract_err("# file:/a mode=77777\n").contains("invalid mode"));
        assert!(extract_err("# file:/a owner=\n").contains("invalid owner"));
        assert!(extract_err("# file:/a owner=foo:\n").contains("invalid owner"));
        assert!(extract_err("# file:/a color=red\n").contains("unknown option 'color=red'"));
    }
}
