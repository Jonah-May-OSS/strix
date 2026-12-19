use super::*;
use pyo3::{
    exceptions::PySystemExit,
    types::{PyBytes, PyList},
};
use std::{path::Path, time::Duration};

fn measure(py: Python<'_>, dir: &Path, operation: &str) -> PyResult<()> {
    let sys = py.import("sys")?;
    let mut blocked = vec![
        "agents",
        "litellm",
        "openai",
        "strix.interface.main",
        "strix.interface.viewer.server",
    ];
    let start = Instant::now();
    if operation == "notification" {
        blocked.extend(["requests", "jinja2", "strix.config", "strix.skills"]);
        let update = py.import("strix.interface.update_check")?;
        let path = dir.join("update-check.json");
        update.setattr(
            "_CACHE_PATH",
            py.import("pathlib")?.call_method1("Path", (&path,))?,
        )?;
        fs::write(path, br#"{"latest_version":"9.9.9"}"#)?;
        let options = PyDict::new(py);
        options.set_item("current", "1.0")?;
        options.set_item("respect_skip", true)?;
        let result = update.call_method("_cache", ("status",), Some(&options))?;
        assert!(result.get_item("available")?.eq("9.9.9")?);
    } else {
        blocked.extend(["requests", "reportlab", "pypdf"]);
        let root = dir.to_str().unwrap();
        if operation == "ticket" {
            sys.setattr(
                "argv",
                PyList::new(
                    py,
                    [
                        "strix",
                        "ticket",
                        "github",
                        root,
                        "sample",
                        "--repo",
                        "example/demo",
                    ],
                )?,
            )?;
            let err = py
                .import("strix.interface.entrypoint")?
                .call_method0("main")
                .unwrap_err();
            if !err.is_instance_of::<PySystemExit>(py) {
                return Err(err);
            }
            assert!(err.value(py).getattr("code")?.eq(0)?);
        } else {
            let native = py.import("strix.interface.viewer.native")?;
            let binary = native.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
            assert!(!binary.is_none());
            let binary = binary.str()?.extract::<String>()?;
            let args = PyList::new(
                py,
                [binary.as_str(), "pdf", root, "--password-stdin", "-o", "-"],
            )?;
            let pdf =
                native.call_method1("run_native", (args, PyBytes::new(py, b"fixture-password")))?;
            let bytes = pdf.cast::<PyBytes>()?.as_bytes();
            assert!(bytes.starts_with(b"%PDF-") && bytes.windows(8).any(|w| w == b"/Encrypt"));
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let modules = sys.getattr("modules")?;
    for name in blocked {
        assert!(!modules.contains(name)?, "{operation} loaded {name}");
    }
    fs::write(
        dir.join("measurement.json"),
        json!([elapsed, peak_mib(py)?]).to_string(),
    )?;
    Ok(())
}

#[test]
fn local_reporting_budget() {
    const CHILD: &str = "STRIX_TEST_LOCAL_REPORT_OPERATION";
    if let Ok(operation) = std::env::var(CHILD) {
        Python::attach(|py| {
            if let Err(e) = measure(py, &std::env::current_dir().unwrap(), &operation) {
                e.print(py);
                panic!("probe failed");
            }
        });
        return;
    }
    for (operation, seconds, mib) in [
        ("notification", 1., 64.),
        ("ticket", 1., 64.),
        ("pdf", 3., 150.),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("run.json"), br#"{"run_name":"example"}"#).unwrap();
        fs::write(
            root.join("vulnerabilities.json"),
            br#"[{"id":"sample","title":"Example","severity":"low"}]"#,
        )
        .unwrap();
        let mut times = vec![];
        let mut memory = vec![];
        for _ in 0..3 {
            let stdout = root.join("output");
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "startup::local_reporting_budget", "--nocapture"])
                .current_dir(root)
                .env(CHILD, operation)
                .stdout(fs::File::create(&stdout).unwrap())
                .spawn()
                .unwrap();
            let start = Instant::now();
            while child.try_wait().unwrap().is_none() {
                if start.elapsed() > Duration::from_secs(30) {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{operation} timed out");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let output = fs::read_to_string(stdout).unwrap();
            assert!(child.wait().unwrap().success(), "{operation}: {output}");
            if operation == "ticket" {
                let mut stream =
                    serde_json::Deserializer::from_str(&output[output.find('{').unwrap()..])
                        .into_iter::<Value>();
                assert_eq!(
                    stream.next().unwrap().unwrap()["payload"]["title"],
                    "Example"
                );
            }
            let sample = root.join("measurement.json");
            let [elapsed, peak]: [f64; 2] =
                serde_json::from_slice(&fs::read(&sample).unwrap()).unwrap();
            fs::remove_file(sample).unwrap();
            times.push(elapsed);
            memory.push(peak);
        }
        times.sort_by(f64::total_cmp);
        memory.sort_by(f64::total_cmp);
        println!("{operation} median {:.3}s, {:.1} MiB", times[1], memory[1]);
        assert!(
            times[1] < seconds && memory[1] < mib,
            "{operation}: {times:?}, {memory:?}"
        );
    }
}
