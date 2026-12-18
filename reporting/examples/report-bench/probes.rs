//! Control offline host benchmarks without including driver memory or startup in samples.
use super::{artifacts, Result, BASE, TARGET};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Display {
    times: [u64; 11],
    rss: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Accounting {
    reads: [u64; 6],
    writes: [u64; 8],
    ledger: u64,
    restores: [u64; 6],
    reloads: [u64; 6],
    journal: u64,
    active_journal: u64,
    rss: [u64; 6],
}

fn fixture(accounting: bool) -> Value {
    if accounting {
        Value::Array(
            (0..100)
                .map(|i| {
                    json!({
                        "id":format!("item-{i}"),"title":format!("Sample {i}"),
                        "description":"example ".repeat(120),"severity":"medium","finding_class":"dynamic",
                        "timestamp":"2026-07-02 10:00:00 UTC"
                    })
                })
                .collect(),
        )
    } else {
        let items = (0..30)
            .map(|i| {
                json!({"title":"Local sample","id":i.to_string(),"method":"get",
                       "endpoint":"/example","severity":"low"})
            })
            .collect::<Vec<_>>();
        json!({"items":items,"pagination":{"page":1,"total_pages":2,"total":60}})
    }
}

fn check_saved(root: &Path) -> Result {
    let read =
        |name: &str| -> Result<Value> { Ok(serde_json::from_slice(&fs::read(root.join(name))?)?) };
    let findings = read("vulnerabilities.json")?;
    let sarif = read("findings.sarif")?;
    let coverage = read("coverage.json")?;
    if findings.as_array().map(Vec::len) != Some(100)
        || sarif["runs"][0]["results"].as_array().map(Vec::len) != Some(100)
        || coverage["summary"]["findings_filed"] != 100
        || artifacts::markdown(root.to_str().ok_or("invalid benchmark path")?)?.len() != 100
    {
        return Err("incomplete saved artifacts".into());
    }
    Ok(())
}

fn rounded(v: f64) -> f64 {
    (v * 100.).round() / 100.
}
fn mib(bytes: u64) -> f64 {
    rounded(bytes as f64 / 1048576.)
}
fn ms(nanos: u64) -> f64 {
    rounded(nanos as f64 / 1_000_000.)
}
fn warm(samples: &mut [u64]) -> f64 {
    let values = &mut samples[1..];
    values.sort_unstable();
    let middle = values.len() / 2;
    rounded((values[middle] as f64 + values[(values.len() - 1) / 2] as f64) / 2_000_000.)
}

pub(super) fn run(accounting: bool) -> Result {
    let reporter = env::var_os("STRIX_REPORT_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(TARGET).join("report-bench"))
        .canonicalize()?;
    let root = env::current_dir()?;
    let adapter = root.join(BASE).join("probes.py");
    let mode = if accounting { "accounting" } else { "display" };
    artifacts::isolated(|dir| {
        let input = Path::new(dir).join("fixture.json");
        fs::write(&input, serde_json::to_vec(&fixture(accounting))?)?;
        let result = Command::new(env::var_os("PYTHON").unwrap_or_else(|| "python".into()))
            .arg(adapter)
            .arg(mode)
            .current_dir(dir)
            .env("STRIX_REPORT_BIN", reporter)
            .env("STRIX_TELEMETRY", "0")
            .env("LITELLM_LOCAL_MODEL_COST_MAP", "True")
            .env("HOME", dir)
            .env("USERPROFILE", dir)
            .env(
                "PYTHONPATH",
                env::join_paths(std::iter::once(root).chain(env::split_paths(
                    &env::var_os("PYTHONPATH").unwrap_or_default(),
                )))?,
            )
            .stdin(fs::File::open(input)?)
            .stderr(std::process::Stdio::inherit())
            .output()?;
        if !result.status.success() {
            return Err(format!("{mode} adapter failed").into());
        }
        let summary = if accounting {
            let mut data: Accounting = serde_json::from_slice(&result.stdout)?;
            check_saved(&Path::new(dir).join("strix_runs/benchmark"))?;
            let [initial, ledger, snapshot, saved, restored, reloaded] = data.rss.map(mib);
            json!({"initial_mib":initial,"ledger_ms":ms(data.ledger),"ledger_mib":ledger,
                "snapshot_ms":warm(&mut data.reads),"snapshot_mib":snapshot,
                "save_ms":warm(&mut data.writes),"saved_mib":saved,
                "reload_ms":warm(&mut data.reloads),"reloaded_mib":reloaded,
                "restore_ms":warm(&mut data.restores),"restored_mib":restored,"journal_bytes":data.journal,"active_journal_bytes":data.active_journal})
        } else {
            let mut data: Display = serde_json::from_slice(&result.stdout)?;
            json!({"first_ms":ms(data.times[0]),"repeat_ms":warm(&mut data.times),"combined_mib":mib(data.rss)})
        };
        println!("{summary}");
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn warm_samples_exclude_initialization() {
        assert_eq!(warm(&mut [999999999, 3000000, 1000000, 2000000]), 2.);
        assert_eq!(warm(&mut [0, 3000000, 1000000, 2000000, 4000000]), 2.5);
        assert_eq!(mib(1572864), 1.5);
    }
    #[test]
    fn probe_fixtures_are_stable() {
        let display = fixture(false);
        assert_eq!(display["items"].as_array().unwrap().len(), 30);
        assert_eq!(display["pagination"]["total"], 60);
        assert_eq!(fixture(true)[99]["id"], "item-99");
    }
}
