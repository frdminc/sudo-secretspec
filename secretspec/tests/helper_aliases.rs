//! Packages install `git-credential-secretspec` and
//! `docker-credential-secretspec` as relative links to `secretspec`. Each link
//! must behave like the standalone binary of the same name.
#![cfg(unix)]

use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use tempfile::TempDir;

const GIT: &str = "git-credential-secretspec";
const DOCKER: &str = "docker-credential-secretspec";
const SIGPIPE: i32 = 13;
const REQUEST: &str = "protocol=https\nhost=github.com\n\n";

struct Fixture {
    _temp: TempDir,
    root: PathBuf,
    /// Holds the standalone helper binaries under their own names.
    standalone: PathBuf,
    /// Laid out like a package: `secretspec` plus a relative link per helper.
    packaged: PathBuf,
    manifest: String,
}

impl Fixture {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let root = temp.path().to_path_buf();
        let standalone = root.join("standalone");
        let packaged = root.join("packaged");
        for directory in [&standalone, &packaged, &root.join("docker")] {
            fs::create_dir(directory).unwrap();
        }
        symlink(
            env!("CARGO_BIN_EXE_git-credential-secretspec"),
            standalone.join(GIT),
        )
        .unwrap();
        symlink(
            env!("CARGO_BIN_EXE_docker-credential-secretspec"),
            standalone.join(DOCKER),
        )
        .unwrap();
        symlink(
            env!("CARGO_BIN_EXE_secretspec"),
            packaged.join("secretspec"),
        )
        .unwrap();
        for name in [GIT, DOCKER] {
            symlink("secretspec", packaged.join(name)).unwrap();
        }

        let manifest = root.join("secretspec.toml");
        fs::write(
            &manifest,
            r#"
[project]
name = "helper-aliases"
revision = "1.0"
require_reason = false

[profiles.default]
USERNAME = { description = "Synthetic username", default = "synthetic-user", providers = ["null"] }
TOKEN = { description = "Synthetic token", default = "token=value", providers = ["null"] }
"#,
        )
        .unwrap();
        let fixture = Self {
            _temp: temp,
            manifest: manifest.to_str().unwrap().to_string(),
            root,
            standalone,
            packaged,
        };

        let mut configure = Command::new(fixture.packaged.join("secretspec"));
        configure.args([
            "--file",
            &fixture.manifest,
            "docker",
            "configure",
            "--registry",
            "ghcr.io",
            "--token-secret",
            "TOKEN",
            "--username-secret",
            "USERNAME",
            "--provider",
            "null",
            "--yes",
        ]);
        fixture.isolate(&mut configure, &fixture.packaged);
        let output = configure.output().unwrap();
        assert!(
            output.status.success(),
            "docker configure failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fixture
    }

    /// Gives the command an empty environment apart from fixture paths.
    fn isolate(&self, command: &mut Command, path: &Path) {
        command
            .env_clear()
            .current_dir(&self.root)
            .env("PATH", path)
            .env("HOME", &self.root)
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("DOCKER_CONFIG", self.root.join("docker"));
    }

    fn spawn(&self, directory: &Path, name: &str, search: bool, args: &[&str]) -> Child {
        let mut command = if search {
            Command::new(name)
        } else {
            Command::new(directory.join(name))
        };
        self.isolate(&mut command, directory);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn run(
        &self,
        directory: &Path,
        name: &str,
        search: bool,
        args: &[&str],
        input: &str,
    ) -> (Option<i32>, String, String) {
        let mut child = self.spawn(directory, name, search, args);
        // A helper that rejects its arguments may exit before reading input.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let Output {
            status,
            stdout,
            stderr,
        } = child.wait_with_output().unwrap();
        // A direct invocation echoes its own path in usage text.
        let text = |bytes: Vec<u8>| {
            String::from_utf8(bytes)
                .unwrap()
                .replace(directory.to_str().unwrap(), "<bin>")
        };
        (status.code(), text(stdout), text(stderr))
    }

    /// Runs both layouts, directly and through `PATH`, and requires identical
    /// status, stdout and stderr. Returns the packaged stdout.
    fn same(&self, name: &str, args: &[&str], input: &str, code: i32) -> String {
        let mut stdout = String::new();
        for search in [false, true] {
            let expected = self.run(&self.standalone, name, search, args, input);
            let actual = self.run(&self.packaged, name, search, args, input);
            assert_eq!(actual, expected, "{name} {args:?} search={search}");
            assert_eq!(actual.0, Some(code), "{name} {args:?}: {actual:?}");
            stdout = actual.1;
        }
        stdout
    }

    fn git_args<'a>(&'a self, password: &'a str, operation: &'a str) -> [&'a str; 9] {
        [
            "--url",
            "https://github.com",
            "--file",
            &self.manifest,
            "--username-secret",
            "USERNAME",
            "--password-secret",
            password,
            operation,
        ]
    }
}

#[test]
fn docker_alias_matches_the_standalone_helper() {
    let fixture = Fixture::new();

    let found = fixture.same(DOCKER, &["get"], "ghcr.io\n", 0);
    assert!(found.contains(r#""Secret":"token=value""#), "{found}");
    assert!(found.contains(r#""Username":"synthetic-user""#), "{found}");

    let missing = fixture.same(DOCKER, &["get"], "unknown.example.com\n", 1);
    assert_eq!(missing, "credentials not found in native keychain\n");

    fixture.same(DOCKER, &["get"], "ghcr.io/path\n", 1);
    for operation in ["store", "erase", "list", "unknown"] {
        fixture.same(DOCKER, &[operation], "{}", 1);
    }
    fixture.same(DOCKER, &[], "", 1);
    fixture.same(DOCKER, &["get", "extra"], "", 1);
    fixture.same(DOCKER, &["--help"], "", 0);
    fixture.same(DOCKER, &["-h"], "", 0);
    for flag in ["--version", "-v"] {
        let version = fixture.same(DOCKER, &[flag], "", 0);
        assert!(version.starts_with(DOCKER), "{version}");
    }
}

#[test]
fn git_alias_matches_the_standalone_helper() {
    let fixture = Fixture::new();

    let found = fixture.same(GIT, &fixture.git_args("TOKEN", "get"), REQUEST, 0);
    assert!(found.contains("username=synthetic-user\n"), "{found}");
    assert!(found.contains("password=token=value\n"), "{found}");

    let other = "protocol=https\nhost=example.com\n\n";
    let unmatched = fixture.same(GIT, &fixture.git_args("TOKEN", "get"), other, 0);
    assert_eq!(unmatched, "");

    for operation in ["store", "erase", "capability"] {
        fixture.same(GIT, &fixture.git_args("TOKEN", operation), REQUEST, 0);
    }
    fixture.same(GIT, &fixture.git_args("TOKEN", "get"), "nonsense\n\n", 1);
    fixture.same(GIT, &fixture.git_args("UNDECLARED", "get"), REQUEST, 1);
    fixture.same(GIT, &[], "", 2);
    fixture.same(GIT, &["--help"], "", 0);
    let version = fixture.same(GIT, &["--version"], "", 0);
    assert!(version.starts_with(GIT), "{version}");
}

#[test]
fn closed_stdout_ends_each_alias_like_its_standalone_helper() {
    let fixture = Fixture::new();
    let git_args = fixture.git_args("TOKEN", "get");
    let cases: [(&str, &[&str], &str, Option<i32>); 2] = [
        (GIT, &git_args, REQUEST, Some(SIGPIPE)),
        (DOCKER, &["get"], "ghcr.io\n", None),
    ];
    for (name, args, input, signal) in cases {
        let [expected, actual] = [&fixture.standalone, &fixture.packaged].map(|directory| {
            let mut child = fixture.spawn(directory, name, true, args);
            // Both helpers wait for input, so the reader is gone before they write.
            drop(child.stdout.take());
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap().status
        });
        assert_eq!(actual.code(), expected.code(), "{name}");
        assert_eq!(actual.signal(), expected.signal(), "{name}");
        assert_eq!(actual.signal(), signal, "{name}");
        assert!(!actual.success(), "{name}");
    }
}

#[test]
fn other_names_still_run_the_command_line_interface() {
    let fixture = Fixture::new();
    symlink("secretspec", fixture.packaged.join("secretspec-renamed")).unwrap();
    for name in ["secretspec", "secretspec-renamed"] {
        for search in [false, true] {
            let (code, stdout, _) =
                fixture.run(&fixture.packaged, name, search, &["--version"], "");
            assert_eq!(code, Some(0), "{name}");
            assert!(stdout.starts_with("secretspec "), "{name}: {stdout}");
        }
    }
}

#[test]
fn git_credential_fill_runs_the_alias_from_path() {
    let fixture = Fixture::new();
    let system = env::var_os("PATH").unwrap_or_default();
    let path =
        env::join_paths(std::iter::once(fixture.packaged.clone()).chain(env::split_paths(&system)))
            .unwrap();
    let manifest = fixture.manifest.replace('\'', "'\\''");
    let helper = format!(
        "credential.https://github.com.helper=secretspec --url https://github.com --file '{manifest}' --username-secret USERNAME --password-secret TOKEN"
    );
    let mut git = Command::new("git");
    fixture.isolate(&mut git, &fixture.packaged);
    let mut child = git
        .env("PATH", path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "credential.helper=", "-c", &helper])
        .args(["credential", "fill"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(REQUEST.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "git credential fill failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("username=synthetic-user\n"), "{stdout}");
    assert!(stdout.contains("password=token=value\n"), "{stdout}");
}
