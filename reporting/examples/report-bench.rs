//! Offline benchmark driver. Run from the checkout root.
#[path = "report-bench/artifacts.rs"]
mod artifacts;
#[path = "report-bench/probes.rs"]
mod probes;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, BufWriter, Write},
    path::Path,
    process::{Command, Stdio},
};

const BASE: &str = "benchmarks/rust-report";
const TARGET: &str = "benchmarks/rust-report/target";
const SIZES: [usize; 3] = [1, 1000, 50000];
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

// Field order is part of the benchmark input, including unsorted nested keys.
#[derive(Serialize)]
struct Dependency {
    package_name: &'static str,
    package_ecosystem: &'static str,
    installed_version: &'static str,
    fixed_version: &'static str,
}

#[derive(Serialize)]
struct Extra<'a> {
    dependency_metadata: Dependency,
    fix_effort: &'static str,
    assumptions: &'static str,
    evidence: &'a str,
}

#[derive(Serialize)]
struct Report<'a> {
    id: String,
    title: &'static str,
    severity: &'static str,
    timestamp: &'static str,
    description: &'static str,
    impact: &'static str,
    target: &'static str,
    endpoint: &'static str,
    method: &'static str,
    cvss: &'a Value,
    remediation_steps: &'static str,
    #[serde(flatten)]
    extra: Option<&'a Extra<'a>>,
}

fn fixture(mut out: impl Write, count: usize) -> Result {
    let ratings = [
        ("high", json!(7.2)),
        ("medium", json!(5.1)),
        ("critical", json!(9.8)),
        ("low", json!(3.2)),
        ("info", json!(0)),
    ];
    let evidence = "Local package inventory. ".repeat(32);
    let extra = Extra {
        dependency_metadata: Dependency {
            package_name: "example",
            package_ecosystem: "npm",
            installed_version: "1.0.0",
            fixed_version: "1.0.1",
        },
        fix_effort: "trivial",
        assumptions: "Component ships in the deployed build.",
        evidence: &evidence,
    };
    out.write_all(b"[")?;
    for i in 0..count {
        if i != 0 {
            out.write_all(b",")?;
        }
        let (severity, cvss) = &ratings[i % ratings.len()];
        let dependency = i % 3 == 1;
        serde_json::to_writer(
            &mut out,
            &Report {
                id: format!("vuln-{i:06}"),
                title: if dependency {
                    "Résumé — dependency review"
                } else {
                    "SQL Injection"
                },
                severity,
                timestamp: "2026-07-02 10:00:00 UTC",
                description: "User input reaches SQL query unsanitized.",
                impact: "Database read access.",
                target: "https://app.example.com",
                endpoint: "/api/login",
                method: "POST",
                cvss,
                remediation_steps: "Review the affected component.\nVerify the correction.",
                extra: dependency.then_some(&extra),
            },
        )?;
    }
    out.write_all(b"]")?;
    out.flush()?;
    Ok(())
}

fn fixtures() -> Result {
    for count in SIZES {
        let path = format!("{TARGET}/report-{count}.json");
        fixture(BufWriter::new(fs::File::create(&path)?), count)?;
        println!("{count} {}", fs::metadata(path)?.len());
    }
    Ok(())
}

fn stage(target: &Path) -> Result {
    let stage = target.join("images");
    fs::create_dir(&stage)?;
    for name in [
        "__init__.py",
        "core/__init__.py",
        "core/paths.py",
        "interface/__init__.py",
        "interface/entrypoint.py",
        "interface/tickets.py",
        "interface/viewer/__init__.py",
        "interface/viewer/transcript.py",
    ] {
        let relative = Path::new("baseline/strix").join(name);
        let dest = stage.join(&relative);
        fs::create_dir_all(dest.parent().unwrap())?;
        fs::copy(target.join(relative), dest)?;
    }
    fs::copy(target.join("report-bench"), stage.join("report-bench"))?;
    for name in ["reference.py", "Dockerfile"] {
        fs::copy(Path::new(BASE).join(name), stage.join(name))?;
    }
    Ok(())
}

fn commands(mode: &str, file: &str, id: Option<&str>) -> [Vec<String>; 2] {
    let mut python = vec![
        env::var("PYTHON").unwrap_or_else(|_| "python".into()),
        format!("{BASE}/reference.py"),
    ];
    let mut rust = vec![format!("{TARGET}/report-bench")];
    for cmd in [&mut python, &mut rust] {
        cmd.extend([mode.into(), file.into()]);
        cmd.extend(id.map(String::from));
    }
    if mode == "jira" {
        rust.extend(["--project".into(), "DEMO".into()]);
    }
    [python, rust]
}

fn output_hash(cmd: &[String]) -> Result<[u8; 32]> {
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut hash = Sha256::new();
    let read = io::copy(&mut child.stdout.take().unwrap(), &mut hash);
    let status = child.wait()?;
    read?;
    if !status.success() {
        return Err(format!("{cmd:?} failed with {status}").into());
    }
    Ok(hash.finalize().into())
}

fn check(pair: &[Vec<String>; 2]) -> Result {
    if output_hash(&pair[0])? != output_hash(&pair[1])? {
        return Err(format!("output mismatch for {:?}", pair[1]).into());
    }
    Ok(())
}

fn edge_checks(file: &str) -> Result {
    let reject = |mode: &str, id: Option<&str>| -> Result {
        let [_, cmd] = commands(mode, file, id);
        let status = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.code() != Some(1) {
            return Err(format!("expected rejection of {cmd:?}, got {status}").into());
        }
        Ok(())
    };
    for bad in ["{}", "[", "[] trailing", "[null]"] {
        fs::write(file, bad)?;
        reject("json", None)?;
    }
    fs::write(file, r#"[{"id":"x"},{"id":"x"}]"#)?;
    reject("github", Some("x"))?;
    reject("jira", Some("missing"))?;
    fs::write(file, r#"[{"id":"x","update_history":123}]"#)?;
    reject("markdown", None)?;
    for data in [
        "[]",
        r#"[{"id":"x","severity":" HIGH "},{},{"severity":"Info"}]"#,
    ] {
        fs::write(file, data)?;
        for mode in ["summary", "json", "markdown"] {
            check(&commands(mode, file, None))?;
        }
    }
    fs::write(
        file,
        concat!(
            "\u{feff}",
            r#"[{"id":"x","title":"  Multi\nline  🌍","cvss":0,"evidence":"private","remediation_steps":["first","second"]}]"#
        ),
    )?;
    for mode in ["github", "jira"] {
        check(&commands(mode, file, Some("x")))?;
    }
    Ok(())
}

fn sample(line: &str) -> Result<[f64; 3]> {
    let values = line
        .split_whitespace()
        .map(str::parse::<f64>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if values.len() != 3 || values[0] <= 0.0 || values.iter().any(|v| !v.is_finite() || *v < 0.0) {
        return Err("invalid measurement".into());
    }
    Ok([values[0], values[1], values[2]])
}

fn medians(samples: [[f64; 3]; 5]) -> [f64; 3] {
    std::array::from_fn(|i| {
        let mut column = samples.map(|row| row[i]);
        column.sort_by(f64::total_cmp);
        column[2]
    })
}

fn run(cmd: &[String], input: Option<&str>) -> Result<Vec<u8>> {
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env(
            "STRIX_REPORT_BIN",
            fs::canonicalize(format!("{TARGET}/report-bench"))?,
        )
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .spawn()?;
    let sent = if let Some(text) = input {
        child.stdin.take().unwrap().write_all(text.as_bytes())
    } else {
        Ok(())
    };
    let out = child.wait_with_output()?;
    sent?;
    if !out.status.success() {
        return Err(format!("{cmd:?} failed with {}", out.status).into());
    }
    Ok(out.stdout)
}

fn measure<const N: usize>(
    commands: &[Vec<String>; N],
    input: Option<&str>,
    before: impl Fn(usize) -> Result,
) -> Result<[[f64; 3]; N]> {
    let mut samples = [[[0.; 3]; 5]; N];
    for (round, reverse) in [false, true, false, true, false].into_iter().enumerate() {
        for n in 0..N {
            let i = if reverse { N - 1 - n } else { n };
            before(i)?;
            let mut cmd = vec![format!("{TARGET}/measure")];
            cmd.extend_from_slice(&commands[i]);
            samples[i][round] = sample(std::str::from_utf8(&run(&cmd, input)?)?)?;
        }
    }
    Ok(samples.map(medians))
}

fn compare() -> Result {
    let file = format!("{TARGET}/edge-{}.json", std::process::id());
    fs::File::create_new(&file)?;
    let result = edge_checks(&file);
    fs::remove_file(file)?;
    result?;
    println!("rows,mode,runtime,wall_ms,cpu_ms,peak_kib,rows_per_second");
    for count in SIZES {
        let file = format!("{TARGET}/report-{count}.json");
        let last = format!("vuln-{:06}", count - 1);
        for mode in ["summary", "json", "markdown", "github", "jira"] {
            let id = matches!(mode, "github" | "jira").then_some(last.as_str());
            let pair = commands(mode, &file, id);
            check(&pair)?;
            let times = measure(&pair, None, |_| Ok(()))?;
            for (name, [wall, cpu, kib]) in ["python", "rust"].into_iter().zip(times) {
                println!(
                    "{count},{mode},{name},{:.3},{:.3},{kib:.0},{:.0}",
                    wall * 1000.,
                    cpu * 1000.,
                    count as f64 / wall
                );
                io::stdout().flush()?;
            }
        }
    }
    Ok(())
}

fn main() -> Result {
    fs::create_dir_all(TARGET)?;
    match env::args().nth(1).as_deref() {
        Some("fixtures") => fixtures(),
        Some("stage") => stage(Path::new(TARGET)),
        Some("pages") => artifacts::pages(),
        Some("bundle") => artifacts::bundles(),
        Some("pdf") => artifacts::pdfs(),
        Some("display") => probes::run(false),
        Some("accounting") => probes::run(true),
        Some("compare") => compare(),
        _ => Err(
            "expected fixtures, stage, pages, bundle, pdf, display, accounting or compare".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn python_fixture_hashes() -> Result {
        for (count, expected) in SIZES.into_iter().zip([
            "eea7b91b080b147de65ca0b82b17ea9ccd9b512bc282b7ee7e7ed4adeabd5ce2",
            "fa9c8b2ecddd76ab9530ecab849a1de608d0980b1ee43727b1ee80bd3fc204f0",
            "4dba94479a8c9b02d8ec2ef97d4a7e7195fb489c4e8526aa30f4f8eb221e0071",
        ]) {
            let mut hash = Sha256::new();
            fixture(BufWriter::new(&mut hash), count)?;
            assert_eq!(format!("{:x}", hash.finalize()), expected);
        }
        Ok(())
    }

    #[test]
    fn independent_medians_and_strict_samples() {
        assert_eq!(sample("0.01 0 321\n").unwrap(), [0.01, 0., 321.]);
        for line in ["", "0 1 2", "NaN 0 1", "1 -1 1", "1 1 1 1"] {
            assert!(sample(line).is_err());
        }
        assert_eq!(
            medians([
                [1., 4., 0.],
                [3., 2., 2.],
                [2., 3., 4.],
                [4., 1., 3.],
                [5., 0., 1.]
            ]),
            [3., 2., 2.]
        );
    }
}
