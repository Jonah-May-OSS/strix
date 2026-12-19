//! Keep each startup measurement in a fresh interpreter, outside the SDK tests.
use pyo3::{prelude::*, types::PyDict};
use serde_json::{json, Value};
use std::{fs, process::Command, time::Instant};

#[cfg(windows)]
fn peak_mib(_: Python<'_>) -> PyResult<f64> {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut info = PROCESS_MEMORY_COUNTERS::default();
    let size = std::mem::size_of_val(&info) as u32;
    // SAFETY: the current process pseudo-handle is valid and the output
    // buffer is a writable PROCESS_MEMORY_COUNTERS of the specified size.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut info, size) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(info.PeakWorkingSetSize as f64 / 1048576.)
}
#[cfg(unix)]
fn peak_mib(py: Python<'_>) -> PyResult<f64> {
    let r = py.import("resource")?;
    let rss: f64 = r
        .call_method1("getrusage", (r.getattr("RUSAGE_SELF")?,))?
        .getattr("ru_maxrss")?
        .extract()?;
    Ok(rss
        / if cfg!(target_os = "macos") {
            1048576.
        } else {
            1024.
        })
}

fn probe(py: Python<'_>, dir: &std::path::Path) -> PyResult<()> {
    let modules = py.import("sys")?.getattr("modules")?;
    let start = Instant::now();
    let report = py.import("strix.report")?;
    assert!(!modules.contains("strix.report.dedupe")?);
    for name in modules.try_iter()? {
        let name = name?.extract::<String>()?;
        assert!(name != "agents" && !name.starts_with("agents."));
    }
    let root = py.import("pathlib")?.getattr("Path")?.call1((dir,))?;
    let rows = py.import("json")?.call_method1(
        "loads",
        (r#"[{"id":"sample","title":"Example","severity":"low"}]"#,),
    )?;
    let result = py
        .import("strix.report.writer")?
        .call_method1("publish_run", (&root, PyDict::new(py), rows))?;
    assert!(result.is_empty()?);
    let sarif: Value = serde_json::from_slice(&fs::read(dir.join("findings.sarif"))?).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let elapsed = start.elapsed().as_secs_f64();
    for name in [
        "agents",
        "litellm",
        "openai",
        "strix.interface.main",
        "strix.interface.viewer.server",
        "strix.report.state",
        "pygments",
        "reportlab",
        "pypdf",
    ] {
        assert!(!modules.contains(name)?, "writer loaded {name}");
    }
    fs::write(
        dir.join("sample.json"),
        json!([elapsed, peak_mib(py)?]).to_string(),
    )?;
    for name in [
        "agents",
        "litellm",
        "openai",
        "requests",
        "httpx",
        "strix.telemetry",
    ] {
        modules.set_item(name, py.None())?;
    }
    let lazy = report.getattr("check_duplicate")?;
    assert!(lazy.is(&py
        .import("strix.report.dedupe")?
        .getattr("check_duplicate")?));
    let record = json!({"run_name":"test","llm_usage":{"requests":1,"cost":1.2,"input_tokens":45,"agents":[{"agent_id":"a","input_tokens":45,"estimated_cost":1.2}]}});
    fs::write(dir.join("run.json"), record.to_string())?;
    let state = py
        .import("strix.report.state")?
        .call_method1("ReportState", ("test",))?;
    state.setattr("_run_dir", root)?;
    state.call_method0("hydrate_from_run_dir")?;
    assert!(state
        .call_method0("get_total_llm_usage")?
        .get_item("input_tokens")?
        .eq(45)?);
    assert!(state.call_method0("get_total_llm_cost")?.eq(1.2)?);
    assert!(state
        .call_method0("get_process_llm_usage")?
        .get_item("requests")?
        .eq(0)?);
    py.import("strix.report.writer")?
        .getattr("_records")?
        .call_method0("close")?;
    Ok(())
}

#[test]
fn offline_startup() {
    const CHILD: &str = "STRIX_TEST_REPORT_FRESH_PROCESS";
    if let Some(output) = std::env::var_os(CHILD) {
        let dir = tempfile::tempdir().unwrap();
        Python::attach(|py| {
            if let Err(err) = probe(py, dir.path()) {
                err.print(py);
                panic!("offline probe failed")
            }
        });
        fs::copy(dir.path().join("sample.json"), output).unwrap();
        return;
    }
    let mut times = vec![];
    let mut memory = vec![];
    for _ in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().ends_with("_COST_PER_MTOK") {
                cmd.env_remove(k);
            }
        }
        let output = cmd
            .args(["--exact", "offline_startup"])
            .current_dir(dir.path())
            .env(CHILD, dir.path().join("sample.json"))
            .env("STRIX_LLM", "local/unpriced")
            .env("HOME", dir.path())
            .env("USERPROFILE", dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let [elapsed, peak]: [f64; 2] =
            serde_json::from_slice(&fs::read(dir.path().join("sample.json")).unwrap()).unwrap();
        times.push(elapsed);
        memory.push(peak);
    }
    times.sort_by(f64::total_cmp);
    memory.sort_by(f64::total_cmp);
    assert!(times[1] < 3.0, "seconds: {times:?}");
    assert!(memory[1] < 64.0, "MiB: {memory:?}");
}

#[test]
fn implementation_and_package_tests_have_no_python_sources() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        for item in fs::read_dir(dir).unwrap() {
            let entry = item.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                if path != root.join("target") {
                    dirs.push(path);
                }
            } else {
                assert!(
                    !matches!(
                        path.extension().and_then(|e| e.to_str()),
                        Some("py" | "pyi" | "pyw" | "pyc" | "pyo")
                    ),
                    "Unexpected Python source or bytecode at {}",
                    path.display()
                );
            }
        }
    }
}

#[path = "host/startup.rs"]
mod startup;
