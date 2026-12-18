//! The public extension must work with the worker transport unavailable.
use pyo3::{prelude::*, types::PyDict};
use serde_json::{json, Value};

fn check(test: impl for<'p> FnOnce(Python<'p>, &Bound<'p, PyModule>) -> PyResult<()>) {
    Python::attach(|py| {
        let modules = py.import("sys").unwrap().getattr("modules").unwrap();
        for name in ["strix.utils.local_policy", "strix.interface.viewer.native"] {
            modules.set_item(name, py.None()).unwrap();
        }
        let module = py.import("strix.interface.terminal_text").unwrap();
        let file = module
            .getattr("__file__")
            .unwrap()
            .extract::<String>()
            .unwrap();
        assert!(file.ends_with(".so") || file.ends_with(".pyd"), "{file}");
        if let Err(err) = test(py, &module) {
            err.print(py);
            panic!("display failed")
        }
    });
}

fn render(
    module: &Bound<'_, PyModule>,
    view: &str,
    data: Value,
    show: bool,
    external: bool,
) -> PyResult<String> {
    let py = module.py();
    let stream = py.import("io")?.call_method0("StringIO")?;
    let opts = PyDict::new(py);
    opts.set_item("file", &stream)?;
    opts.set_item("width", 180)?;
    opts.set_item("force_terminal", false)?;
    let console = py
        .import("rich.console")?
        .call_method("Console", (), Some(&opts))?;
    let record = py
        .import("json")?
        .call_method1("loads", (data.to_string(),))?;
    let flags = PyDict::new(py);
    flags.set_item("show", show)?;
    flags.set_item("external", external)?;
    flags.set_item(
        "path",
        py.import("pathlib")?.call_method1("Path", ("file\x07",))?,
    )?;
    module.call_method("print_account", (console, view, record), Some(&flags))?;
    stream.call_method0("getvalue")?.extract()
}

#[test]
fn account_fields_stay_local_and_markup_is_literal() {
    check(|_, module| {
        let record = json!({
            "api_token":"private-token",
            "device_name":"[bold]private-device[/]\x1b[2J",
            "scope_profile":"private_profile\x07",
            "scopes":["private-grant\x1b",{"token":"private-nested"}],
            "scope_ceiling":["private-ceiling\n"],
            "organization_id":"private-org",
            "organization_name":"[link=private]name[/link]",
            "email":"abc@example.invalid","app_url":"https://example.invalid",
            "expires_at":1800000000
        });
        for view in [
            "session",
            "scopes",
            "whoami",
            "updated",
            "login",
            "workspace",
        ] {
            let text = render(module, view, record.clone(), true, true)?;
            assert!(!text.contains("private-token") && !text.contains("private-nested"));
            assert!(!text.contains(['\x07', '\x1b']));
            match view {
                "session" => assert!(text.contains(r"[bold]private-device[/]\x1b[2J")),
                "whoami" => {
                    assert!(text.contains("Token expires: 1800000000"));
                    assert!(text.contains("https://example.invalid"));
                }
                "workspace" => assert!(text.contains("not stored") && !text.contains("file")),
                "login" => {
                    assert!(text.contains(r"file\x07") && text.contains("abc@example.invalid"))
                }
                _ => {}
            }
            if matches!(view, "login" | "workspace" | "whoami") {
                assert!(text.contains("[link=private]name[/link]"));
            }
            if matches!(view, "session" | "scopes" | "updated") {
                assert!(text.contains(r"Private Profile\x07 · 1 scope granted"));
                assert!(text.contains(r"private-grant\x1b"));
            }
            if matches!(view, "session" | "scopes") {
                assert!(text.contains(r"private-ceiling\x0a"));
            }
        }
        let hidden = render(module, "session", record, false, false)?;
        assert!(!hidden.contains("private-grant") && !hidden.contains("private-ceiling"));
        Ok(())
    })
}

#[test]
fn absent_or_malformed_fields_use_defaults() {
    check(|_, module| {
        let bad = json!({"scope_profile":null,"scopes":123,"scope_ceiling":"not a list",
            "device_name":false,"organization_name":[],"expires_at":true});
        let text = render(module, "session", bad.clone(), false, false)?;
        for expected in [
            "this device",
            "unknown",
            "Custom",
            "0 scopes granted",
            "0 maximum",
        ] {
            assert!(text.contains(expected), "{text}");
        }
        assert!(!render(module, "whoami", bad, false, false)?.contains("expires"));
        assert!(
            render(module, "whoami", json!({"expires_at":42.5}), false, false)?.contains("42.5")
        );
        assert!(render(
            module,
            "workspace",
            json!({"organization_id":"Example"}),
            false,
            false
        )?
        .contains("Example"));
        assert!(render(module, "invalid", json!({}), false, false).is_err());
        Ok(())
    })
}

#[test]
fn control_ranges_are_visible_but_unicode_text_is_unchanged() {
    check(|py, module| {
        let sanitize = module.getattr("sanitize_terminal_text")?;
        let safe = "مرحبا 👩‍💻 א e\u{301}";
        assert!(sanitize.call1((safe,))?.eq(safe)?);
        assert!(sanitize.call1((123,))?.eq("123")?);
        for range in [
            0..=31,
            127..=159,
            0x61c..=0x61c,
            0x200e..=0x200f,
            0x2028..=0x202e,
            0x2066..=0x2069,
        ] {
            for code in range {
                let expected = if code <= 255 {
                    format!("\\x{code:02x}")
                } else {
                    format!("\\u{code:04x}")
                };
                assert!(sanitize
                    .call1((char::from_u32(code).unwrap().to_string(),))?
                    .eq(expected)?);
            }
        }
        let chr = py.import("builtins")?.getattr("chr")?;
        let surrogate = chr.call1((0xdc80,))?;
        let input = surrogate.call_method1("__add__", ("\x1b",))?;
        assert!(sanitize
            .call1((input,))?
            .eq(surrogate.call_method1("__add__", (r"\x1b",))?)?);
        let markup = module.call_method1("terminal_markup", ("[red]label[/]\x07",))?;
        let text = py
            .import("rich.text")?
            .getattr("Text")?
            .call_method1("from_markup", (markup,))?;
        assert!(text.getattr("plain")?.eq(r"[red]label[/]\x07")?);
        Ok(())
    })
}
