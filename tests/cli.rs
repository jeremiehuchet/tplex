//! End-to-end tests of the tplex binary, with a fake `rbw` in the PATH.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

/// Prints `pw-<entry>`, fails for the `missing` entry, logs its arguments to `rbw.log`.
const FAKE_RBW: &str = r#"#!/bin/sh
[ "$1" = unlocked ] && exit 0
printf '%s|' "$@" >> "$(dirname "$0")/rbw.log"; echo >> "$(dirname "$0")/rbw.log"
for last; do :; done
[ "$last" = missing ] && { echo "rbw: no entry found" >&2; exit 1; }
echo "pw-$last"
"#;

struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        fs::write(bin.join("rbw"), FAKE_RBW).unwrap();
        fs::set_permissions(bin.join("rbw"), fs::Permissions::from_mode(0o755)).unwrap();
        Sandbox { dir }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.path().join(path)
    }

    fn file(&self, path: &str, content: &str) -> &Self {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
        self
    }

    fn rbw_calls(&self) -> String {
        fs::read_to_string(self.path("bin/rbw.log")).unwrap_or_default()
    }

    /// Runs tplex in the sandbox directory with `stdin` as input.
    fn run(&self, args: &[&str], stdin: &str) -> Run {
        let path = format!(
            "{}:{}",
            self.path("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let mut child = Command::new(env!("CARGO_BIN_EXE_tplex"))
            .args(args)
            .current_dir(self.dir.path())
            .env("PATH", path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        Run(child.wait_with_output().unwrap())
    }
}

struct Run(Output);

impl Run {
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.0.stdout).into_owned()
    }

    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.0.stderr).into_owned()
    }

    fn success(self) -> Self {
        assert!(
            self.0.status.success(),
            "stdout:\n{}\nstderr:\n{}",
            self.stdout(),
            self.stderr()
        );
        self
    }

    fn failure(self) -> Self {
        assert!(!self.0.status.success(), "stdout:\n{}", self.stdout());
        self
    }
}

const EXAMPLE_FILE: &str = r#"{
  services.postgres = {
    # file:/var/lib/secrets/postgres/env mode=0400
    # SOME_PASSWORD={{ bw("services/pg") }}
    # SOME_USER={{ bw("services/pg#username") }}
    environmentFile = "/var/lib/secrets/postgres/env";
  };
}
"#;

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn example_dry_run() {
    let sandbox = Sandbox::new();
    sandbox.file(
        "README.md",
        r#"
# Hello title

This is a test file for tplex

# file:/var/lib/secrets/private.nix
# {
#   password = "{{ bw('some/folder/entry') }}";
#   project = "{{ bw('some/folder/entry#attribute name') }}";
# }

# this is another title and it should to be part of the template
"#,
    );

    let run = sandbox
        .run(&["--dry-run", "-o", "out/", "README.md"], "")
        .success();

    assert_eq!(
        run.stdout(),
        r#"==> out/var/lib/secrets/private.nix (README.md:6, current owner, mode 0600)
{
  password = "SECRET";
  project = "SECRET";
}

create       out/var/lib/secrets/private.nix  (README.md:6)
"#
    );
    assert_eq!(sandbox.rbw_calls(), "");
}

#[test]
fn example_no_dry_run() {
    let sandbox = Sandbox::new();
    sandbox.file(
        "README.md",
        r#"
# Hello title

This is a test file for tplex

# file:/var/lib/secrets/private.nix
# {
#   password = "{{ bw('some/folder/entry') }}";
#   project = "{{ bw('some/folder/entry#attribute name') }}";
# }

# this is another title and it should to be part of the template
"#,
    );

    let run = sandbox.run(&["-o", "out/", "README.md"], "").success();

    assert_eq!(
        run.stdout(),
        r#"create       out/var/lib/secrets/private.nix  (README.md:6)
Apply 1 change(s)? [y/N] aborted, nothing written
"#
    );
    // Secrets are read before confirming, to compare the result with the existing files.
    assert_eq!(
        sandbox.rbw_calls(),
        "get|--folder|some/folder|entry|\nget|--folder|some/folder|--field|attribute name|entry|\n"
    );
    assert!(!sandbox.path("out").exists());
}

#[test]
fn dry_run_hides_secrets_and_writes_nothing() {
    let sandbox = Sandbox::new();
    sandbox.file("config.nix", EXAMPLE_FILE);

    let run = sandbox
        .run(&["--dry-run", "-o", "out/", "config.nix"], "")
        .success();

    assert_eq!(
        run.stdout(),
        "==> out/var/lib/secrets/postgres/env (config.nix:3, current owner, mode 0400)\n\
         SOME_PASSWORD=SECRET\n\
         SOME_USER=SECRET\n\
         \n\
         create       out/var/lib/secrets/postgres/env  (config.nix:3)\n"
    );
    assert!(!sandbox.path("out").exists());
    assert_eq!(sandbox.rbw_calls(), "");
}

#[test]
fn dry_run_reports_existing_files_as_maybe_updated() {
    let sandbox = Sandbox::new();
    sandbox
        .file("config.nix", EXAMPLE_FILE)
        .file("out/var/lib/secrets/postgres/env", "old\n");

    let run = sandbox
        .run(&["--dry-run", "-o", "out/", "config.nix"], "")
        .success();

    assert!(
        run.stdout()
            .ends_with("maybe update out/var/lib/secrets/postgres/env  (config.nix:3)\n")
    );
}

#[test]
fn writes_after_confirmation_then_reports_unchanged_and_updated_files() {
    let sandbox = Sandbox::new();
    sandbox.file("config.nix", EXAMPLE_FILE);
    let env = sandbox.path("out/var/lib/secrets/postgres/env");

    let run = sandbox.run(&["-o", "out/", "config.nix"], "y\n").success();
    assert_eq!(
        run.stdout(),
        "create       out/var/lib/secrets/postgres/env  (config.nix:3)\n\
         Apply 1 change(s)? [y/N] wrote out/var/lib/secrets/postgres/env\n"
    );
    assert_eq!(
        fs::read_to_string(&env).unwrap(),
        "SOME_PASSWORD=pw-pg\nSOME_USER=pw-pg\n"
    );
    assert_eq!(mode(&env), 0o400);
    assert_eq!(
        sandbox.rbw_calls(),
        "get|--folder|services|pg|\nget|--folder|services|--field|username|pg|\n"
    );

    let run = sandbox.run(&["-o", "out/", "config.nix"], "").success();
    assert_eq!(
        run.stdout(),
        "unchanged    out/var/lib/secrets/postgres/env  (config.nix:3)\nnothing to do\n"
    );

    sandbox.file(
        "config.nix",
        &EXAMPLE_FILE.replace("SOME_USER", "SOME_LOGIN"),
    );
    let run = sandbox
        .run(&["-o", "out/", "config.nix"], "yes\n")
        .success();
    assert!(
        run.stdout()
            .starts_with("update       out/var/lib/secrets/postgres/env")
    );
    assert!(
        fs::read_to_string(&env)
            .unwrap()
            .contains("SOME_LOGIN=pw-pg")
    );
}

#[test]
fn nothing_is_written_without_confirmation() {
    let sandbox = Sandbox::new();
    sandbox.file("config.nix", EXAMPLE_FILE);

    for answer in ["n\n", "\n", ""] {
        let run = sandbox.run(&["-o", "out/", "config.nix"], answer).success();
        assert!(run.stdout().ends_with("aborted, nothing written\n"));
        assert!(!sandbox.path("out").exists());
    }
}

#[test]
fn nothing_is_written_when_a_secret_is_missing() {
    let sandbox = Sandbox::new();
    sandbox.file(
        "config.nix",
        "# file:/a\n# A={{ bw('smtp') }}\n\n# file:/b\n# B={{ bw('missing') }}\n",
    );

    let run = sandbox.run(&["-o", "out/", "config.nix"], "y\n").failure();

    assert!(
        run.stderr()
            .contains("config.nix:5: bw: rbw cannot find secret 'missing'"),
        "{}",
        run.stderr()
    );
    assert!(!sandbox.path("out").exists());
}

#[test]
fn single_file_output() {
    let sandbox = Sandbox::new();
    sandbox.file("config.nix", EXAMPLE_FILE);

    sandbox
        .run(&["-o", "out/env", "config.nix"], "y\n")
        .success();
    assert!(sandbox.path("out/env").exists());

    sandbox.file("two.nix", "# file:/a\n# a\n# file:/b\n# b\n");
    let run = sandbox.run(&["-o", "out/env", "two.nix"], "y\n").failure();
    assert!(
        run.stderr().contains("2 templates were found"),
        "{}",
        run.stderr()
    );
}

#[test]
fn directories_require_recursive() {
    let sandbox = Sandbox::new();
    sandbox.file("hosts/config.nix", EXAMPLE_FILE);

    let run = sandbox.run(&["--dry-run", "hosts"], "").failure();
    assert_eq!(
        run.stderr(),
        "error: hosts is a directory, use --recursive\n"
    );
}

#[test]
fn recursive_search_respects_gitignore_and_skips_binary_files() {
    let sandbox = Sandbox::new();
    sandbox
        .file("hosts/.gitignore", "ignored/\n")
        .file("hosts/a.nix", "# file:/a\n# a\n")
        .file("hosts/sub/b.conf", "# file:/b\n# b\n")
        .file("hosts/ignored/c.nix", "# file:/c\n# c\n");
    fs::write(sandbox.path("hosts/binary"), b"# file:/d\n# d\n\0\xff").unwrap();

    let run = sandbox
        .run(&["--dry-run", "-r", "-o", "out/", "hosts"], "")
        .success();

    let report: Vec<_> = run
        .stdout()
        .lines()
        .filter(|l| l.starts_with("create"))
        .map(str::to_string)
        .collect();
    assert_eq!(
        report,
        [
            "create       out/a  (hosts/a.nix:1)",
            "create       out/b  (hosts/sub/b.conf:1)"
        ]
    );
}

#[test]
fn no_template_found() {
    let sandbox = Sandbox::new();
    sandbox.file("config.nix", "{ }\n");

    let run = sandbox.run(&["config.nix"], "").success();
    assert_eq!(run.stdout(), "no template found\n");
}
