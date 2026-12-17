use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn invoke(args: &[&str], dir: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_strix-report"))
        .arg("shell-completions")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(args).unwrap())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn complete(line: &str, dir: &Path) -> Vec<String> {
    let mut words = vec!["--candidates"];
    words.extend(line.split(' '));
    let result = invoke(&words, dir);
    assert!(result.status.success(), "{line}");
    String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

fn candidates(line: &str) -> Vec<String> {
    complete(line, Path::new("."))
}
fn includes(line: &str, expected: &str) {
    let items = candidates(line);
    for item in expected.split_whitespace() {
        assert!(items.iter().any(|s| s == item), "{line} missing {item}")
    }
}

#[test]
fn groups_aliases_and_nested_verbs() {
    assert_eq!(candidates("cl"), ["cloud"]);

    includes("", "completions");
    assert_eq!(candidates("cloud work"), ["workspace", "workspaces"]);
    includes("cloud domains ", "test-users");
    assert_eq!(
        candidates("cloud domains test-users in"),
        ["inbox", "inbox-message"]
    );
    includes("cloud billing auto-topup ", "update --json");
    includes("cloud vulns retest-", "retest-bulk");
    includes("cloud vulns retest-bulk --", "--vulnerability-ids");
    assert!(!candidates("cloud vulns retest-bulk --").contains(&"--wait".into()));
}

#[test]
fn leaf_options_and_defaults() {
    for (line,expected) in [
 ("cloud scans start --","--domain-ids --json --wait --source --approve-sha256 --dry-run --include-hidden --wait-timeout"),
 ("cloud billing auto-topup update --","--enabled --no-enabled --no-monthly-cap"),
 ("cloud credits --","--json --token --app-url --timeout --help"),
 ("cloud logout --","--json"),
 ("cloud workspace use --","--scopes --json --token --app-url --timeout"),
 ("cloud scans list --status running --","--page --limit --json"),
 ("cloud scans get scan-1 --","--json --token --app-url --timeout"),
 ("cloud audit --","--page --limit --json --output --force"),
 ("cloud audit --page 2 --","--limit --format --json"),
 ("cloud workspace --","--json --token --app-url --timeout"),
 ("cloud integrations connect gitlab --","--provider-token --instance-url --account-email --installation-id"),
 ("cloud integrations disconnect --","--installation-id"),
 ("cloud connectors get connector-1 --","--include-command --no-include-command"),
 ("cloud tokens create --","--expires-at --rbac-scopes"),
 ("cloud session scopes set ","minimal recommended full"),
 ]{includes(line,expected)}
    for line in [
        "cloud scans list --page ",
        "cloud scans start --approve-sha256 ",
        "cloud login --workspace ",
    ] {
        assert!(candidates(line).is_empty())
    }
}

#[test]
fn only_keyed_commands_offer_idempotency() {
    for line in [
        "cloud scans start --idemp",
        "cloud scans rerun scan-1 --idemp",
        "cloud schedules create --idemp",
        "cloud schedules trigger schedule-1 --idemp",
    ] {
        assert_eq!(candidates(line), ["--idempotency-key"])
    }
    assert!(candidates("cloud scans list --idemp").is_empty());
}

#[test]
fn paths_preserve_spaces_and_omit_terminal_controls() {
    let dir = std::env::temp_dir().join(format!("strix-completion-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("source tree")).unwrap();
    for name in ["source.txt", "request.json", "request\u{85}.json"] {
        fs::write(dir.join(name), "").unwrap()
    }
    #[cfg(unix)]
    for name in ["request\nname", "request\x1b]52;c;payload\x07"] {
        fs::write(dir.join(name), "").unwrap()
    }
    for (line, expected) in [
        ("cloud scans start --source sou", "source tree/"),
        ("cloud scans start --source=sou", "--source=source tree/"),
        ("cloud scans report scan-1 --output req", "request.json"),
        ("cloud audit --output req", "request.json"),
        ("cloud scans start --data @req", "@request.json"),
        ("cloud scans start --data=@req", "--data=@request.json"),
    ] {
        assert_eq!(complete(line, &dir), [expected])
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn scripts_help_and_safe_errors() {
    for shell in ["bash", "fish", "zsh"] {
        let result = invoke(&[shell], Path::new("."));
        assert!(result.status.success());
        let script = String::from_utf8(result.stdout).unwrap();
        assert!(script.contains("completions --candidates"));
        if shell == "bash" {
            assert!(script.contains(r#"COMPREPLY=("${candidates[@]}")"#));
            assert!(script.contains("while IFS= read -r candidate"));
            assert!(!script.contains("mapfile"));
        }
    }
    let err = invoke(&["powershell\x1b]52;c;payload\x07"], Path::new("."));
    assert_eq!(err.status.code(), Some(2));
    let message = String::from_utf8(err.stderr).unwrap();
    assert!(
        message.contains("Choose zsh, bash, or fish")
            && !message.contains('\x1b')
            && message.contains("\\x1b")
    );
    assert!(invoke(&[], Path::new(".")).status.success());
    assert_eq!(invoke(&[""], Path::new(".")).status.code(), Some(2));
}
