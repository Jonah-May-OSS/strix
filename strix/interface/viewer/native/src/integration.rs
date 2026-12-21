//! Use a fresh binding module per test so a failed assertion cannot change
//! the user's auth path or the worker used by another test.
use super::*;
use std::fs;
use tempfile::tempdir;

fn fixture<'py>(py: Python<'py>, root: &std::path::Path) -> PyResult<Module<'py>> {
    let m = PyModule::new(py, "native")?;
    native(&m)?;
    m.setattr(
        "__file__",
        root.join("strix/interface/viewer/native/__init__.pyd"),
    )?;
    m.setattr("AUTH_PATH", root.join("viewer-auth.json"))?;
    Ok(m)
}

#[test]
fn legacy_status_restart_and_forget() -> PyResult<()> {
    let dir = tempdir()?;
    Python::attach(|py| {
        let m = fixture(py, dir.path())?;
        let path = dir.path().join("viewer-auth.json");
        fs::write(
            &path,
            r#"{"email":"user@example.invalid","token":"private","verified_at":"2099-01-01T00:00:00Z"}"#,
        )?;
        let pipe = m.getattr("_auth_pipe")?;
        assert!(m
            .call_method0("auth_status")?
            .eq(kw!(py,"email"=>"user@example.invalid","verified"=>true))?);
        pipe.call_method0("close")?;
        assert!(m.call_method0("is_verified")?.is_truthy()?);
        fs::write(
            &path,
            r#"{"email":"user@example.invalid","token":"private","verified_at":0}"#,
        )?;
        assert!(!m.call_method0("is_verified")?.is_truthy()?);
        m.call_method0("forget")?;
        assert!(!path.exists());
        assert!(m
            .call_method0("auth_status")?
            .eq(kw!(py,"email"=>py.None(),"verified"=>false))?);
        pipe.call_method0("close")?;
        Ok(())
    })
}

#[test]
fn missing_worker_does_not_unlock_history() -> PyResult<()> {
    let dir = tempdir()?;
    Python::attach(|py| {
        let m = fixture(py, dir.path())?;
        // Exercise the real path resolver without touching process-wide env.
        let missing = "strix-test-missing-report-worker";
        let resolve = m.getattr("executable")?;
        let binary = resolve.call1((missing, "STRIX_TEST_MISSING_REPORT_BIN"))?;
        assert!(binary.is_none());
        let mock = py.import("unittest.mock")?.call_method(
            "Mock",
            (),
            Some(&kw!(py,"return_value"=>binary)),
        )?;
        m.setattr("executable", mock)?;
        assert!(!m.call_method0("is_verified")?.is_truthy()?);
        assert!(m
            .call_method0("forget")
            .unwrap_err()
            .is_instance(py, &m.getattr("RelayError")?));
        Ok(())
    })
}

#[test]
fn otp_handoff_only_returns_email() -> PyResult<()> {
    let dir = tempdir()?;
    Python::attach(|py| {
        let m = fixture(py, dir.path())?;
        let email = "user@example.invalid";
        let reply = kw!(py,"ok"=>true,"email"=>email,"token"=>"private");
        let relay = py.import("unittest.mock")?.call_method(
            "Mock",
            (),
            Some(&kw!(py,"return_value"=>reply)),
        )?;
        m.setattr("_relay", &relay)?;
        let action = kw!(py,"kind"=>"verify","email"=>email,"code"=>"fixture");
        let call = || m.call_method("viewer_relay", (), Some(&action));
        assert!(call()?.eq(kw!(py,"verified"=>true,"email"=>email))?);
        let expected = action.copy()?;
        expected.set_item("auth_path", m.getattr("AUTH_PATH")?.str()?)?;
        relay.call_method1(
            "assert_called_once_with",
            (["viewer-relay"], kw!(py,"action"=>expected)),
        )?;
        relay.setattr("return_value", kw!(py,"ok"=>true))?;
        assert!(call()
            .unwrap_err()
            .is_instance(py, &m.getattr("RelayError")?));
        Ok(())
    })
}

#[test]
fn viewer_directory_and_asset_frames_share_one_pipe() -> PyResult<()> {
    let dir = tempdir()?;
    let default = dir.path().join("alpha");
    let other = dir.path().join("beta");
    fs::create_dir(&other)?;
    fs::write(other.join("run.json"), "{}")?;
    Python::attach(|py| {
        let reader = fixture(py, dir.path())?.call_method0("ReportReader")?;
        let select = |choice: Option<&str>| reader.call_method1("directory", (&default, choice));
        for choice in [None, Some("")] {
            assert!(select(choice)?.eq(&default)?);
        }
        assert!(select(Some("beta"))?.eq(&other)?);
        let (mime, index): (String, Vec<u8>) = reader.call_method1("asset", ("/",))?.extract()?;
        assert!(mime.starts_with("text/html"));
        assert!(String::from_utf8_lossy(&index).contains("<!doctype html>"));
        assert!(select(Some("../secret"))?.is_none());
        assert!(select(Some("beta"))?.eq(&other)?);
        reader.call_method0("close")?;
        Ok(())
    })
}
