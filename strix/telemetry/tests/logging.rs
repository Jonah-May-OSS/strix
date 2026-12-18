use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::{fs, sync::Mutex};
type Obj<'p> = Bound<'p, PyAny>;

fn check(f: impl for<'p> FnOnce(Python<'p>, &Obj<'p>, &Obj<'p>) -> PyResult<()>) {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Python::attach(|py| {
        let api = py.import("strix.telemetry.logging").unwrap();
        let log = py.import("logging").unwrap();
        for name in ["strix", "openai.agents"] {
            log.call_method1("getLogger", (name,))
                .unwrap()
                .setattr("handlers", PyList::empty(py))
                .unwrap();
        }
        let sys = py.import("sys").unwrap();
        let stderr = sys.getattr("stderr").unwrap();
        let result = f(py, &api, &log);
        sys.setattr("stderr", stderr).unwrap();
        if let Err(err) = result {
            err.print(py);
            panic!("logging assertion failed")
        }
    });
}
fn text(out: &Obj<'_>) -> PyResult<String> {
    out.call_method0("getvalue")?.extract()
}
fn debug(py: Python<'_>, flag: bool) -> PyResult<Bound<'_, PyDict>> {
    let opts = PyDict::new(py);
    opts.set_item("debug", flag)?;
    Ok(opts)
}

#[test]
fn console_follows_stderr_and_survives_scan_teardown() {
    check(|py, api, log| {
        let sys = py.import("sys")?;
        let io = py.import("io")?;
        let first = io.call_method0("StringIO")?;
        let second = io.call_method0("StringIO")?;
        sys.setattr("stderr", &first)?;
        for _ in 0..2 {
            api.call_method("setup_console_logging", (), Some(&debug(py, false)?))?;
        }
        for name in ["strix", "openai.agents"] {
            assert_eq!(
                log.call_method1("getLogger", (name,))?
                    .getattr("handlers")?
                    .len()?,
                1
            );
        }
        let logger = log.call_method1("getLogger", ("strix.test",))?;
        logger.call_method1("warning", ("quiet",))?;
        sys.setattr("stderr", &second)?;
        logger.call_method1("error", ("after swap",))?;
        assert_eq!(text(&first)?, "");
        assert!(
            text(&second)?.contains("ERROR") && text(&second)?.contains("strix.test: after swap")
        );
        let root = log.call_method1("getLogger", ("strix",))?;
        let dir = tempfile::tempdir()?;
        let path = py.import("pathlib")?.call_method1("Path", (dir.path(),))?;
        let stop = api.call_method1("setup_scan_logging", (&path,))?;
        assert_eq!(root.getattr("handlers")?.len()?, 2);
        logger.call_method1("error", ("once",))?;
        stop.call0()?;
        stop.call0()?;
        assert_eq!(root.getattr("handlers")?.len()?, 1);
        assert_eq!(text(&second)?.matches("once").count(), 1);
        assert!(fs::read_to_string(dir.path().join("strix.log"))?.contains("once"));
        Ok(())
    })
}

#[test]
fn scan_logging_appends_and_isolates_context() {
    check(|py, api, log| {
        let out = py.import("io")?.call_method0("StringIO")?;
        py.import("sys")?.setattr("stderr", &out)?;
        let dir = tempfile::tempdir()?;
        let path = py.import("pathlib")?.call_method1("Path", (dir.path(),))?;
        let root = log.call_method1("getLogger", ("strix",))?;
        let sdk = log.call_method1("getLogger", ("openai.agents.test",))?;
        for id in ["first", "second"] {
            let stop = api.call_method("setup_scan_logging", (&path,), Some(&debug(py, true)?))?;
            api.call_method1("set_scan_id", (id,))?;
            api.call_method1("set_agent_id", (py.None(),))?;
            let ctx = py.import("contextvars")?.call_method0("copy_context")?;
            ctx.call_method1("run", (api.getattr("set_agent_id")?, "child"))?;
            ctx.call_method1("run", (root.getattr("info")?, "example"))?;
            root.call_method1("info", ("parent",))?;
            sdk.call_method1("debug", ("file only",))?;
            sdk.call_method1("warning", ("visible",))?;
            stop.call0()?;
            assert_eq!(root.getattr("handlers")?.len()?, 0);
        }
        let lines = fs::read_to_string(dir.path().join("strix.log"))?;
        assert!(
            lines.contains("first child strix: example")
                && lines.contains("second - strix: parent")
        );
        assert!(lines.contains("file only"));
        assert!(!text(&out)?.contains("file only") && text(&out)?.contains("visible"));
        Ok(())
    })
}

#[test]
fn only_the_pty_threshold_message_is_filtered() {
    check(|py, api, log| {
        let sdk = log.call_method1("getLogger", ("agents.sandbox.sandboxes.docker",))?;
        sdk.getattr("filters")?.call_method0("clear")?;
        let install = api.getattr("_silence_pty_threshold_warning")?;
        install.call_method0("cache_clear")?;
        install.call0()?;
        install.call0()?;
        assert_eq!(sdk.getattr("filters")?.len()?, 1);
        for (msg, allowed) in [
            (
                "PTY process count reached warning threshold: %s active",
                false,
            ),
            ("other warning %s", true),
        ] {
            let rec =
                log.call_method1("LogRecord", ("sdk", 30, "test", 0, msg, (62,), py.None()))?;
            assert_eq!(sdk.call_method1("filter", (rec,))?.is_truthy()?, allowed);
        }
        Ok(())
    })
}

#[test]
fn unraisable_errors_go_only_to_registered_loggers() {
    check(|py, api, log| {
        let out = py.import("io")?.call_method0("StringIO")?;
        let sys = py.import("sys")?;
        sys.setattr("stderr", &out)?;
        api.call_method0("configure_dependency_logging")?;
        let root = log.call_method1("getLogger", ("strix",))?;
        root.setattr("propagate", false)?;
        let records = py.import("io")?.call_method0("StringIO")?;
        let handler = log.call_method1("StreamHandler", (&records,))?;
        root.call_method1("addHandler", (&handler,))?;
        for (kind, msg) in [
            ("ValueError", None),
            ("ValueError", Some("Finalizing file")),
            ("RuntimeError", None),
            ("KeyError", Some("Exception ignored in: f")),
        ] {
            let cls = py.import("builtins")?.getattr(kind)?;
            let args = py.import("types")?.call_method0("SimpleNamespace")?;
            args.setattr("exc_type", &cls)?;
            args.setattr("exc_value", cls.call1(("closed",))?)?;
            args.setattr("exc_traceback", py.None())?;
            args.setattr("object", py.import("builtins")?.call_method0("object")?)?;
            args.setattr("err_msg", msg)?;
            sys.call_method1("unraisablehook", (&args,))?;
            assert!(text(&records)?.contains(msg.unwrap_or("Exception ignored in <object object")));
            assert!(text(&records)?.contains(kind));
            root.call_method1("removeHandler", (&handler,))?;
            let before = text(&records)?;
            sys.call_method1("unraisablehook", (&args,))?;
            assert_eq!(text(&records)?, before);
            root.call_method1("addHandler", (&handler,))?;
        }
        assert!(text(&out)?.is_empty());
        Ok(())
    })
}
