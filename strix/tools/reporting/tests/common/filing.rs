//! Exercise asynchronous filing and evidence references with local test doubles.
use super::common::{Obj, Run};
use super::{advisory, breakdown, finding_fields, run, EVIDENCE, REASON};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySet},
};
use serde_json::{json, Value};
#[path = "../../../../await_sdk.rs"]
mod await_sdk;
#[path = "record.rs"]
mod record;

struct Patch<'p>(Obj<'p>);
impl Drop for Patch<'_> {
    fn drop(&mut self) {
        let _ = self.0.call_method0("stop");
    }
}
fn patch<'p>(
    module: &Bound<'p, PyModule>,
    name: &str,
    replacement: &Obj<'p>,
) -> PyResult<Patch<'p>> {
    let handle = module
        .py()
        .import("unittest.mock")?
        .getattr("patch")?
        .call_method1("object", (module, name, replacement))?;
    handle.call_method0("start")?;
    Ok(Patch(handle))
}
fn decode(py: Python<'_>, v: Value) -> PyResult<Obj<'_>> {
    py.import("json")?.call_method1("loads", (v.to_string(),))
}
fn encode(obj: &Obj<'_>) -> PyResult<Value> {
    let raw = obj
        .py()
        .import("json")?
        .call_method1("dumps", (obj,))?
        .extract::<String>()?;
    Ok(serde_json::from_str(&raw).unwrap())
}
fn seed(r: &Run<'_>, record: Value) -> PyResult<()> {
    let data = decode(r.state.py(), record)?;
    r.state
        .getattr("vulnerability_reports")?
        .call_method1("append", (data,))?;
    Ok(())
}
fn file<'p>(r: &Run<'p>, overrides: Value) -> PyResult<Obj<'p>> {
    let args = decode(r.state.py(), finding_fields(overrides))?;
    r.tools.call_method("_do_create", (), Some(args.cast()?))
}

fn mock_duplicate<'p>(py: Python<'p>, reply: Value) -> PyResult<(Patch<'p>, Obj<'p>)> {
    let mock = py.import("unittest.mock")?.call_method0("AsyncMock")?;
    mock.setattr("return_value", decode(py, reply)?)?;
    let guard = patch(&py.import("strix.report.dedupe")?, "check_duplicate", &mock)?;
    Ok((guard, mock))
}

#[test]
fn duplicate_verdict_never_edits_existing_report() -> PyResult<()> {
    run(|r| {
        let py = r.state.py();
        seed(r, record::filed())?;
        let (_guard, mock) = mock_duplicate(
            py,
            json!({"is_duplicate":true,"duplicate_id":record::ID,
            "confidence":0.9,"reason":"Same root cause on the same endpoint."}),
        )?;
        let op = file(r, json!({"agent_id":"834f79fb","agent_name":"Validation"}))?;
        let result = encode(&py.import("asyncio")?.call_method1("run", (op,))?)?;
        mock.call_method0("assert_awaited_once")?;
        assert_eq!(result["success"], false);
        assert_eq!(result["duplicate_of"], record::ID);
        assert!(result.get("action").is_none());
        assert_eq!(
            encode(&r.state.getattr("vulnerability_reports")?)?,
            json!([record::filed()])
        );
        Ok(())
    })
}

#[test]
fn dependency_deduplication_receives_metadata() -> PyResult<()> {
    run(|r| {
        let py = r.state.py();
        seed(
            r,
            json!({"id":"vuln-0001","title":"CVE-2024-0001 in other 1.0.0","severity":"low",
            "timestamp":"2026-01-01 00:00:00 UTC","description":"Existing dependency finding.",
            "target":"repo/package.json","cve":"CVE-2024-0001","dependency_metadata":{
            "package_name":"other","installed_version":"1.0.0","package_ecosystem":"npm"}}),
        )?;
        let (_guard, mock) = mock_duplicate(py, json!({"is_duplicate":false}))?;
        let mut fields = advisory();
        let title = "CVE-2024-0001 in sample 1.0.0";
        let desc = "Published advisory affects the pinned version.";
        fields.as_object_mut().unwrap().extend(json!({"title":title,"description":desc,"cve":"CVE-2024-0001",
            "package_name":"sample","installed_version":"1.0.0","advisory_cvss":0.0,"fixed_version":"1.0.1",
            "cwe":null}).as_object().unwrap().clone());
        let op = r.tools.call_method(
            "_do_create_dependency",
            (),
            Some(decode(py, fields)?.cast()?),
        )?;
        let result = py.import("asyncio")?.call_method1("run", (op,))?;
        assert!(result.get_item("success")?.is_truthy()?);
        mock.call_method0("assert_awaited_once")?;
        let candidate = encode(&mock.getattr("await_args")?.getattr("args")?.get_item(0)?)?;
        let score = candidate["dependency_metadata"]["contextual_cvss_score"]
            .as_f64()
            .unwrap();
        assert!((score - 7.5).abs() <= 0.05);
        assert_eq!(
            candidate,
            json!({"title":title,"description":desc,"target":"repo/package.json",
            "cve":"CVE-2024-0001","technical_analysis":null,"dependency_metadata":{
                "package_name":"sample","installed_version":"1.0.0","package_ecosystem":"npm",
                "manifest_path":"package-lock.json","fixed_version":"1.0.1","advisory_cvss":0.0,
                "reachability":"not_reachable","reachability_evidence":EVIDENCE,
                "contextual_cvss_breakdown":breakdown(),"contextual_cvss_score":score,
                "contextual_cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "contextual_cvss_reasoning":REASON}})
        );
        Ok(())
    })
}

#[test]
fn invalid_exchange_id() -> PyResult<()> {
    super::finding(
        json!({"http_exchange_ids":["ok","contains space"]}),
        &["visible ASCII"],
    )?;
    Ok(())
}

#[test]
fn id_limit_applies_after_deduplication() -> PyResult<()> {
    run(|r| {
        let pair = r
            .tools
            .call_method1("_normalize_http_exchange_ids", (["1042"; 11],))?;
        assert!(pair.get_item(1)?.is_empty()?);
        assert!(pair.get_item(0)?.eq(["1042"])?);
        Ok(())
    })
}

fn lookup<'p>(r: &Run<'p>, available: bool) -> PyResult<Patch<'p>> {
    let py = r.state.py();
    let mock = py.import("unittest.mock")?.call_method0("AsyncMock")?;
    if available {
        mock.setattr("return_value", PySet::new(py, ["1042"])?)?;
    } else {
        mock.setattr(
            "side_effect",
            py.import("builtins")?
                .call_method1("RuntimeError", ("Caido client is not available",))?,
        )?;
    }
    patch(&r.tools, "existing_request_ids", &mock)
}

fn verify(available: bool) -> PyResult<()> {
    run(|r| {
        let py = r.state.py();
        let _guard = lookup(r, available)?;
        let ctx = py.import("builtins")?.call_method0("object")?;
        let ids = if available {
            vec!["1042", "1088"]
        } else {
            vec!["1042", "1042", "1088"]
        };
        let op = r
            .tools
            .call_method1("_verify_http_exchange_ids", (ctx, ids))?;
        let result = encode(&py.import("asyncio")?.call_method1("run", (op,))?)?;
        if available {
            assert_eq!(
                result,
                json!([
                    null,
                    ["http_exchange_ids do not exist in the current proxy project: 1088"],
                    null
                ])
            );
        } else {
            assert_eq!(result[0], json!(["1042", "1088"]));
            assert_eq!(result[1], json!([]));
            assert!(result[2].as_str().unwrap().contains("without verification"));
        }
        Ok(())
    })
}
#[test]
fn missing_exchange_rejected() -> PyResult<()> {
    verify(true)
}
#[test]
fn unavailable_lookup_retains_ids_with_warning() -> PyResult<()> {
    verify(false)
}

#[test]
fn persistence_failure_reports_retry_and_rolls_back() -> PyResult<()> {
    run(|r| {
        let py = r.state.py();
        let callback = py.import("unittest.mock")?.call_method0("Mock")?;
        callback.setattr(
            "side_effect",
            py.import("builtins")?
                .call_method1("RuntimeError", ("persistence failed",))?,
        )?;
        r.state.setattr("vulnerability_found_callback", callback)?;
        let op = file(r, json!({"http_exchange_ids":["1042"]}))?;
        let result = encode(&py.import("asyncio")?.call_method1("run", (op,))?)?;
        assert_eq!(result["success"], false);
        let msg = result["error"].as_str().unwrap();
        assert!(msg.contains("persistence failed") && msg.contains("file it again"));
        assert!(r.state.getattr("vulnerability_reports")?.is_empty()?);
        Ok(())
    })
}

#[test]
fn evidence_only_update_retains_ids_and_warning() -> PyResult<()> {
    run(|r| {
        let py = r.state.py();
        let _guard = lookup(r, false)?;
        seed(r, record::filed())?;
        let args = decode(
            py,
            json!({"context":{"agent_id":"root"},"tool_name":"update_vulnerability_report",
            "tool_call_id":"call-1","tool_arguments":"{}"}),
        )?;
        let ctx =
            py.import("agents.tool_context")?
                .call_method("ToolContext", (), Some(args.cast()?))?;
        let body = json!({"report_id":record::ID,"update_reason":"Clearer evidence.","http_exchange_ids":["204"]});
        let op = r
            .tools
            .getattr("update_vulnerability_report")?
            .call_method1("on_invoke_tool", (ctx, body.to_string()))?;
        let raw = py
            .import("asyncio")?
            .call_method1("run", (op,))?
            .extract::<String>()?;
        let result: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(result["success"], true);
        assert!(result["warning"]
            .as_str()
            .unwrap()
            .contains("without verification"));
        assert_eq!(result["report_id"], record::ID);
        let row = encode(&r.state.getattr("vulnerability_reports")?.get_item(0)?)?;
        assert_eq!(row["http_exchange_ids"], json!(["204"]));
        assert_ne!(row, record::filed());
        Ok(())
    })
}

#[pyfunction]
async fn slow_check(
    counters: Py<PyList>,
    _candidate: Py<PyAny>,
    existing: Py<PyAny>,
) -> PyResult<Py<PyDict>> {
    let delay = Python::attach(|py| -> PyResult<_> {
        let c = counters.bind(py);
        let active = c.get_item(0)?.extract::<usize>()? + 1;
        c.set_item(0, active)?;
        c.set_item(1, active.max(c.get_item(1)?.extract::<usize>()?))?;
        Ok(py.import("asyncio")?.call_method1("sleep", (0,))?.unbind())
    })?;
    await_sdk::wait(delay).await?;
    Python::attach(|py| {
        let c = counters.bind(py);
        c.set_item(0, c.get_item(0)?.extract::<usize>()? - 1)?;
        let duplicate = c.get_item(2)?.is_truthy()? && existing.bind(py).is_truthy()?;
        let reply = PyDict::new(py);
        reply.set_item("is_duplicate", duplicate)?;
        if duplicate {
            reply.set_item(
                "duplicate_id",
                existing.bind(py).get_item(0)?.get_item("id")?,
            )?;
        } else {
            reply.set_item("duplicate_id", "")?;
        }
        Ok(reply.unbind())
    })
}

#[test]
fn concurrent_identical_reports_file_once() -> PyResult<()> {
    run(|r| {
        let py = r.state.py();
        let counters = PyList::new(py, [0, 0, 1])?;
        let check = py
            .import("functools")?
            .call_method1("partial", (wrap_pyfunction!(slow_check, py)?, &counters))?;
        let _guard = patch(
            &py.import("strix.report.dedupe")?,
            "check_duplicate",
            &check,
        )?;
        let aio = py.import("asyncio")?;
        let event_loop = aio.call_method0("new_event_loop")?;
        aio.call_method1("set_event_loop", (&event_loop,))?;
        let pair = |a: &str, b: &str| -> PyResult<Value> {
            let first = file(r, json!({"title":a}))?;
            let second = file(r, json!({"title":b}))?;
            let both = aio.call_method1("gather", (first, second))?;
            encode(&event_loop.call_method1("run_until_complete", (both,))?)
        };
        let result = (|| -> PyResult<()> {
            let same = pair("Inventory", "Inventory")?;
            assert_eq!(
                same.as_array()
                    .unwrap()
                    .iter()
                    .filter(|v| v["success"] == true)
                    .count(),
                1
            );
            assert_eq!(
                same.as_array()
                    .unwrap()
                    .iter()
                    .filter(|v| v["success"] == false)
                    .count(),
                1
            );
            assert_eq!(r.state.getattr("vulnerability_reports")?.len()?, 1);
            counters.set_item(1, 0)?;
            counters.set_item(2, false)?;
            pair("First distinct report", "Second distinct report")?;
            assert_eq!(counters.get_item(1)?.extract::<usize>()?, 2);
            assert_eq!(r.state.getattr("vulnerability_reports")?.len()?, 3);
            Ok(())
        })();
        aio.call_method1("set_event_loop", (py.None(),))?;
        event_loop.call_method0("close")?;
        result
    })
}
