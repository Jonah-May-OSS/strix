use super::*;
use std::{
    fs,
    path::PathBuf,
    time::{Duration, UNIX_EPOCH},
};

struct Runs(PathBuf);
impl Runs {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let dir =
            std::env::temp_dir().join(format!("viewer-launch-{:x}", u128::from_le_bytes(random)));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn add(&self, name: &str, record: Value, seconds: u64) -> Result<()> {
        let dir = self.0.join(name);
        fs::create_dir(&dir)?;
        let path = dir.join("run.json");
        fs::write(&path, serde_json::to_vec(&record)?)?;
        fs::File::options()
            .write(true)
            .open(path)?
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds))?;
        Ok(())
    }
    fn plan(&self, args: &[&str]) -> Result<Value> {
        launch(
            &self.0,
            &args.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
        )
    }
}
impl Drop for Runs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn help_and_usage_do_not_need_runs() -> Result<()> {
    let runs = Runs::new();
    let help = runs.plan(&["--help"])?;
    assert_eq!(help["exit"], 0);
    let text = help["message"].as_str().unwrap();
    assert!(text.contains("--host HOST") && text.contains("0.0.0.0"));
    for invalid in [
        &["--port", "65536"][..],
        &["--port=-1"],
        &["--host"],
        &["--host="],
        &["--host", "x\nx"],
        &["--oops"],
        &["a", "b"],
        &["--no-open=true"],
    ] {
        assert_eq!(runs.plan(invalid)?["exit"], 2, "{invalid:?}");
    }
    assert_eq!(runs.plan(&[])?["exit"], 1);
    Ok(())
}

#[test]
fn newest_or_named_run_with_launch_settings_and_without_record_contents() -> Result<()> {
    let runs = Runs::new();
    runs.add(
        "old",
        json!({"status":"completed","end_time":"now","private":"sensitive"}),
        1_000_000_000,
    )?;
    runs.add("new", json!({"status":"running"}), 2_000_000_000)?;
    let latest = runs.plan(&[])?;
    assert_eq!(latest["run"], "new");
    assert_eq!(latest["host"], "127.0.0.1");
    assert_eq!(latest["port"], 0);
    assert_eq!(latest["live"], true);
    assert_eq!(latest["open_browser"], true);
    let named = runs.plan(&["--port=8000", "old", "--host", "0.0.0.0", "--no-open"])?;
    assert_eq!(named["run"], "old");
    assert_eq!(named["host"], "0.0.0.0");
    assert_eq!(named["port"], 8000);
    assert_eq!(named["live"], false);
    assert_eq!(named["open_browser"], false);
    assert_eq!(named["state_label"], "[#22c55e]finished[/]");
    assert!(!named.to_string().contains("sensitive"));
    runs.add("-partial", json!({"status":"failed"}), 1234)?;
    assert_eq!(runs.plan(&["--", "-partial"])?["live"], true);
    Ok(())
}

#[test]
fn only_direct_runs_are_selected_and_diagnostics_are_bounded() -> Result<()> {
    let runs = Runs::new();
    for n in 0..22 {
        runs.add(&format!("run-{n}"), json!({}), 1_000_000_000 + n)?;
    }
    let missing = runs.plan(&["absent\x1b"])?;
    let text = missing["message"].as_str().unwrap();
    assert!(text.contains("absent\\x1b"));
    assert_eq!(text.lines().skip(2).count(), 20);
    assert_eq!(text.lines().nth(2), Some("  run-21"));
    assert_eq!(runs.plan(&["run-1/../run-2"])?["exit"], 1);
    assert_eq!(
        runs.plan(&[runs.0.join("run-1").to_str().unwrap()])?["exit"],
        1
    );
    fs::write(runs.0.join("run-1/run.json"), "not JSON")?;
    assert!(runs.plan(&["run-1"]).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(runs.0.join("run-2"), runs.0.join("link"))?;
        assert_eq!(runs.plan(&["link"])?["exit"], 1);
    }
    Ok(())
}
