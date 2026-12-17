//! Local shell protocol. No API calls, configuration loading or credential lookups.
use serde::Deserialize;
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

const COMMON: &[&str] = &[
    "--json",
    "--token",
    "--workspace-id",
    "--app-url",
    "--timeout",
    "-h",
    "--help",
];
const VALUES: &[&str] = &["--token", "--workspace-id", "--app-url", "--timeout"];
const SESSIONS: &[&str] = &["login", "logout", "whoami", "session", "credits"];

#[derive(Deserialize)]
struct Command<'a> {
    group: &'a str,
    verb: &'a str,
    default: bool,
    method: &'a str,
    path: &'a str,
    #[serde(borrow)]
    params: Vec<(&'a str, Option<&'a str>, &'a str)>,
    binary: bool,
    link: bool,
    wait: bool,
    idempotent: bool,
}

fn matching<'a>(items: impl IntoIterator<Item = &'a str>, prefix: &str) -> Vec<String> {
    let mut out: Vec<_> = items
        .into_iter()
        .filter(|s| s.starts_with(prefix))
        .map(str::to_owned)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn paths(raw: &str, marker: &str, dirs: bool) -> Vec<String> {
    let (base, prefix) = raw
        .rfind(std::path::is_separator)
        .map_or(("", raw), |i| raw.split_at(i + 1));
    let dir = if base.is_empty() {
        PathBuf::from(".")
    } else if base.starts_with("~/") || cfg!(windows) && base.starts_with("~\\") {
        let Some(home) = std::env::home_dir() else {
            return vec![];
        };
        home.join(base[2..].trim_start_matches(std::path::is_separator))
    } else {
        PathBuf::from(base)
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut found = vec![];
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        let is_dir = entry.path().is_dir();
        if dirs && !is_dir {
            continue;
        }
        let suffix = if is_dir { "/" } else { "" };
        found.push((name.to_lowercase(), format!("{marker}{base}{name}{suffix}")));
    }
    found.sort_unstable();
    found.into_iter().map(|(_, s)| s).collect()
}

fn leaf(cmd: &Command<'_>, prior: &[&str], current: &str) -> Vec<String> {
    let write = matches!(cmd.method, "POST" | "PUT" | "PATCH");
    let output = cmd.binary || cmd.path == "/audit";
    let source = cmd.path == "/scans" && cmd.method == "POST";
    for marker in ["--source=", "--output=", "--data=@"] {
        if let Some(raw) = current.strip_prefix(marker) {
            return paths(raw, marker, marker == "--source=");
        }
    }
    if !current.starts_with('-') {
        match prior.last().copied() {
            Some("--source") if source => return paths(current, "", true),
            Some("--output") if output => return paths(current, "", false),
            Some("--data") if write => {
                return match current.strip_prefix('@') {
                    Some(raw) => paths(raw, "@", false),
                    None if current.is_empty() => vec!["@".into()],
                    None => vec![],
                }
            }
            _ => (),
        }
    }
    let mut flags: Vec<String> = COMMON.iter().map(|s| s.to_string()).collect();
    let mut expects_value = prior.last().is_some_and(|s| VALUES.contains(s));
    let mut add = |flag: String, value: bool| {
        expects_value |= value && prior.last().copied() == Some(flag.as_str());
        flags.push(flag);
    };
    for &(name, alias, kind) in &cmd.params {
        let key = alias.map(str::to_owned).unwrap_or_else(|| {
            let mut key = String::new();
            for c in name.chars() {
                if c.is_uppercase() {
                    key.push('-');
                    key.extend(c.to_lowercase())
                } else {
                    key.push(if c == '_' { '-' } else { c })
                }
            }
            key
        });
        add(format!("--{key}"), kind != "bool");
        if kind == "bool" {
            add(format!("--no-{key}"), false)
        }
    }
    if write {
        add("--data".into(), true)
    }
    if cmd.idempotent {
        add("--idempotency-key".into(), true)
    }
    if output {
        add("--output".into(), true);
        add("--force".into(), false)
    }
    if cmd.link {
        add("--no-browser".into(), false)
    }
    if cmd.wait {
        add("--wait".into(), false);
        add("--wait-timeout".into(), true)
    }
    if cmd.path == "/billing/topup" {
        add("--yes".into(), false);
        add("--no-pay".into(), false);
        add("--payment-method".into(), true)
    }
    if source {
        for key in ["--source", "--approve-sha256", "--exclude"] {
            add(key.into(), true)
        }
        for key in [
            "--dry-run",
            "--yes",
            "--show-files",
            "--include-hidden",
            "--include-sensitive",
            "--include-archives",
        ] {
            add(key.into(), false)
        }
    }
    if cmd.path == "/billing/auto-topup" && cmd.method == "PUT" {
        add("--no-monthly-cap".into(), false)
    }
    if expects_value && !current.starts_with('-') {
        return vec![];
    }
    matching(flags.iter().map(String::as_str), current)
}

fn session(group: &str, prior: &[&str], current: &str) -> Vec<String> {
    let mut flags = COMMON.to_vec();
    let mut values = VALUES.to_vec();
    match group {
        "login" => {
            values = vec![
                "--scopes",
                "--scope-profile",
                "--workspace",
                "--device-name",
            ];
            flags = values.clone();
            flags.extend(["--no-browser", "-h", "--help"])
        }
        "whoami" => flags = vec!["--json", "--show-scopes", "-h", "--help"],
        "logout" => flags = vec!["--json", "--local-only", "-h", "--help"],
        "workspaces" => {
            flags.extend(["--scopes", "--scope-profile", "--show-scopes"]);
            values.push("--scopes")
        }
        "session" => {
            flags.push("--show-scopes");
            match prior {
                [] => flags.extend(["show", "scopes", "help"]),
                ["scopes"] => flags.push("set"),
                ["scopes", "set", ..] => {
                    flags.extend(["minimal", "recommended", "full", "--scopes"])
                }
                _ => values.push("--scopes"),
            }
        }
        _ => (),
    }
    if !current.starts_with('-')
        && prior.last().is_some_and(|s| values.contains(s))
        && !matches!(group, "whoami" | "logout")
        && !prior.starts_with(&["scopes", "set"])
    {
        return vec![];
    }
    matching(flags, current)
}

fn candidates(words: &[&str]) -> Vec<String> {
    let (&current, prior) = words.split_last().unwrap_or((&"", &[]));
    if prior.is_empty() {
        return matching(
            ["cloud", "auth", "view", "completions", "completion"],
            current,
        );
    }
    if prior[0] != "cloud" {
        return vec![];
    }
    let table: Vec<Command> =
        serde_json::from_str(include_str!("commands.json")).expect("validated command table");
    let group = match prior.get(1) {
        Some(&"workspace") => "workspaces",
        Some(s) => *s,
        None => "",
    };
    let rest = prior.get(2..).unwrap_or_default();
    if SESSIONS.contains(&group) {
        return session(group, rest, current);
    }
    let commands: Vec<_> = table.iter().filter(|c| c.group == group).collect();
    if commands.is_empty() {
        return matching(
            SESSIONS
                .iter()
                .copied()
                .chain(table.iter().map(|c| c.group))
                .chain(["workspace"]),
            current,
        );
    }
    if group == "workspaces" && rest.first() == Some(&"use") {
        return session(group, &rest[1..], current);
    }
    if rest.first().copied().unwrap_or(current).starts_with('-') {
        if let Some(cmd) = commands.iter().find(|cmd| cmd.default) {
            return leaf(cmd, rest, current);
        }
    }
    let mut next = vec![];
    if group == "workspaces" && rest.is_empty() {
        next.push("use")
    }
    let mut best = None;
    let mut depth = 0;
    for cmd in commands {
        let path: Vec<_> = cmd.verb.split_whitespace().collect();
        if path.starts_with(rest) && path.len() > rest.len() {
            next.push(path[rest.len()])
        }
        if rest.starts_with(&path) && path.len() > depth {
            best = Some(cmd);
            depth = path.len()
        }
    }
    let mut out = matching(next, current);
    if let Some(cmd) = best {
        let flags = leaf(cmd, &rest[depth..], current);
        if depth != rest.len() || out.is_empty() {
            return flags;
        }
        out.extend(flags);
        out.sort_unstable();
        out.dedup();
    }
    out
}

pub fn run() -> ExitCode {
    let Ok(args) = serde_json::from_reader::<_, Vec<String>>(io::stdin().lock()) else {
        return ExitCode::FAILURE;
    };
    let mut out = io::stdout().lock();
    let shell = args
        .first()
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "help".into());
    let script = match shell.as_str() {
        "--candidates" => {
            let words: Vec<_> = args[1..].iter().map(String::as_str).collect();
            for name in candidates(&words) {
                if !name.chars().any(char::is_control) && writeln!(out, "{name}").is_err() {
                    return ExitCode::FAILURE;
                }
            }
            return ExitCode::SUCCESS;
        }
        "-h" | "--help" | "help" => include_str!("help"),
        "bash" => include_str!("bash"),
        "zsh" => include_str!("zsh"),
        "fish" => include_str!("fish"),
        _ => {
            let mut safe = String::new();
            for c in shell.chars() {
                if c.is_control() {
                    safe.push_str(&format!("\\x{:02x}", c as u32))
                } else {
                    safe.push(c)
                }
            }
            eprintln!("Unknown shell: {safe}. Choose zsh, bash, or fish.");
            return ExitCode::from(2);
        }
    };
    if out.write_all(script.as_bytes()).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
