use super::*;

#[test]
fn settled_messages_stay_on_the_private_pipe() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_history")?;
        let pipe = py.import("unittest.mock")?.call_method0("Mock")?;
        let exchange = pipe.getattr("exchange")?;
        m.add("_history", &pipe)?;
        m.add("HISTORY_DIR", "private")?;
        let path = py.import("pathlib")?.call_method1("Path", ("saved",))?;
        let patch = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("object", (native(py)?, "executable"))?;
        let executable = patch.call_method0("start")?;
        executable.setattr("return_value", "reporter")?;
        exchange.setattr("return_value", PyBytes::new(py, b"ok\n"))?;
        record_approval_history(&m, &path, "agent", "reviewed ✓", None)?;
        let args = exchange.getattr("call_args")?.getattr("args")?;
        assert!(args.get_item(0)?.eq("reporter")?);
        let payload = py
            .import("json")?
            .call_method1("loads", (args.get_item(1)?,))?;
        assert!(payload.get_item("op")?.eq("append")?);
        assert!(payload.get_item("content")?.eq("reviewed ✓")?);
        assert!(payload.get_item("summary")?.is_none());
        for bad in [b"error\n".as_slice(), b"{}\n", b""] {
            exchange.setattr("return_value", PyBytes::new(py, bad))?;
            assert!(history_json(&m, &path)
                .unwrap_err()
                .is_instance_of::<PyOSError>(py));
        }
        exchange.setattr("return_value", PyBytes::new(py, b"[]\n"))?;
        assert_eq!(history_json(&m, &path)?.as_bytes(), b"[]");
        patch.call_method0("stop")?;
        Ok(())
    })
}
