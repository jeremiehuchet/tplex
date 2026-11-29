//! tplex — template extractor.
//!
//! Finds templates written in comments, renders them and writes the files they describe:
//!
//! ```nix
//! # file:/var/lib/postgres/env owner=postgres mode=0400
//! # SOME_SECRET={{ bw("services/secret") }}
//! environmentFile = "/var/lib/secrets/postgres/env";
//! ```

mod bw;
mod extract;
mod plan;
mod render;
mod write;

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use ignore::WalkBuilder;

use crate::bw::{Placeholder, Rbw};
use crate::extract::{Owner, Template};
use crate::plan::Output;
use crate::render::Renderer;

/// Generate files from templates written in comments.
///
/// A template starts with a `# file:<absolute path> [owner=<user>[:<group>]] [mode=<octal>]`
/// comment, the comment lines that follow are its minijinja body. Secrets are read from
/// Bitwarden/Vaultwarden with `{{ bw("[folder/]entry[#field]") }}`, which uses rbw.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Search templates in every file of the given directories (respects .gitignore)
    #[arg(short, long)]
    recursive: bool,

    /// Directory (ending with /) prefixed to the generated paths, or the file to write
    /// when a single template is found. The template owners are ignored.
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Show the files that would be written, with SECRET in place of the secrets
    #[arg(long)]
    dry_run: bool,

    /// Files to search templates in (or directories, with --recursive)
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let templates = find_templates(&cli.paths, cli.recursive)?;
    if templates.is_empty() {
        println!("no template found");
        return Ok(());
    }
    let output = cli.output.map(Output::new);
    let targets = plan::targets(&templates, output.as_ref())?;
    // with -o the user is trying things out, the files stay theirs
    let use_owners = output.is_none();

    if cli.dry_run {
        dry_run(&templates, &targets, use_owners)
    } else {
        apply(&templates, &targets, use_owners)
    }
}

/// Shows every file with `SECRET` in place of the secrets, writes nothing.
fn dry_run(templates: &[Template], targets: &[PathBuf], use_owners: bool) -> Result<()> {
    let renderer = Renderer::new(Arc::new(Placeholder));
    let mut changes = Vec::new();
    for (template, target) in templates.iter().zip(targets) {
        let content = renderer.render(template)?;
        println!(
            "==> {} ({}, {}, mode {:04o})",
            target.display(),
            template.origin(),
            owner_label(owner(template, use_owners)),
            template.mode
        );
        println!("{content}");
        changes.push((
            plan::change(target, None, template.mode, None)?,
            target.as_path(),
            template,
        ));
    }
    print!("{}", plan::report(&changes));
    Ok(())
}

/// Reads the secrets, shows what changes, asks for confirmation and writes the files.
fn apply(templates: &[Template], targets: &[PathBuf], use_owners: bool) -> Result<()> {
    Rbw::unlock()?;
    let renderer = Renderer::new(Arc::new(Rbw));
    // every secret is read before anything is written
    let contents = templates
        .iter()
        .map(|template| renderer.render(template))
        .collect::<Result<Vec<_>>>()?;

    let mut changes = Vec::new();
    for ((template, target), content) in templates.iter().zip(targets).zip(&contents) {
        let owner = owner(template, use_owners)
            .map(write::resolve)
            .transpose()?;
        let change = plan::change(target, Some(content), template.mode, owner)?;
        changes.push((change, target.as_path(), template));
    }
    print!("{}", plan::report(&changes));

    let count = changes
        .iter()
        .filter(|(change, ..)| change.writes())
        .count();
    if count == 0 {
        println!("nothing to do");
        return Ok(());
    }
    if !confirm(&format!("Apply {count} change(s)? [y/N] "))? {
        println!("aborted, nothing written");
        return Ok(());
    }

    for ((change, target, template), content) in changes.iter().zip(&contents) {
        if change.writes() {
            write::write(target, content, template.mode, owner(template, use_owners))?;
            println!("wrote {}", target.display());
        }
    }
    Ok(())
}

fn owner(template: &Template, use_owners: bool) -> Option<&Owner> {
    template.owner.as_ref().filter(|_| use_owners)
}

fn owner_label(owner: Option<&Owner>) -> String {
    match owner {
        Some(Owner {
            user,
            group: Some(group),
        }) => format!("owner {user}:{group}"),
        Some(Owner { user, group: None }) => format!("owner {user}"),
        None => "current owner".to_string(),
    }
}

fn confirm(question: &str) -> Result<bool> {
    print!("{question}");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// Extracts the templates of the given files, or of every text file of the given
/// directories when `recursive`.
fn find_templates(paths: &[PathBuf], recursive: bool) -> Result<Vec<Template>> {
    let mut templates = Vec::new();
    for path in paths {
        if path.is_dir() {
            if !recursive {
                bail!("{} is a directory, use --recursive", path.display());
            }
            for file in walk(path)? {
                // binary or non UTF-8 files can't contain templates
                if let Some(content) = read_text(&file)? {
                    templates.extend(extract::extract(file, &content)?);
                }
            }
        } else {
            let content = fs::read_to_string(path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            templates.extend(extract::extract(path, &content)?);
        }
    }
    Ok(templates)
}

/// Every file under `dir`, skipping `.git` and what `.gitignore` files exclude.
fn walk(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let walker = WalkBuilder::new(dir)
        .hidden(false)
        .require_git(false)
        .filter_entry(|entry| entry.file_name() != ".git")
        .sort_by_file_name(|a, b| a.cmp(b))
        .build();
    for entry in walker {
        let entry = entry?;
        if entry.file_type().is_some_and(|t| t.is_file()) {
            files.push(entry.into_path());
        }
    }
    Ok(files)
}

fn read_text(file: &Path) -> Result<Option<String>> {
    let bytes = fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    if bytes.contains(&0) {
        return Ok(None);
    }
    Ok(String::from_utf8(bytes).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn owner_labels() {
        let owner = |user: &str, group: Option<&str>| Owner {
            user: user.into(),
            group: group.map(Into::into),
        };
        assert_eq!(owner_label(Some(&owner("a", Some("b")))), "owner a:b");
        assert_eq!(owner_label(Some(&owner("a", None))), "owner a");
        assert_eq!(owner_label(None), "current owner");
    }
}
