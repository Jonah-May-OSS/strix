//! Exercise the installed read-only reporting API with real report records.
//! Each case owns a temporary run directory and restores the previous state.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::sync::Mutex;

const SQL: &str = "SQL Injection in login";
const JS: &str = "Reflected XSS in search";
const DEP: &str = "CVE-2021-23337 in lodash 4.17.20";
type Obj<'p> = Bound<'p, PyAny>;
struct Run<'p> {
    state: Obj<'p>,
    tools: Bound<'p, PyModule>,
    api: Bound<'p, PyModule>,
    previous: Obj<'p>,
    temp: Obj<'p>,
}
impl Drop for Run<'_> {
    fn drop(&mut self) {
        let _ = self
            .api
            .call_method1("set_global_report_state", (&self.previous,));
        let _ = self.temp.call_method0("cleanup");
    }
}

fn run(test: impl FnOnce(&Run<'_>) -> PyResult<()>) -> PyResult<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Python::attach(|py| {
        let api = py.import("strix.report.state")?;
        let previous = api.call_method0("get_global_report_state")?;
        let tools = py.import("strix.tools.reporting.tool")?;
        let state = api.call_method1("ReportState", ("test-run",))?;
        let temp = py.import("tempfile")?.call_method0("TemporaryDirectory")?;
        let path = py
            .import("pathlib")?
            .call_method1("Path", (temp.getattr("name")?,))?;
        state.setattr("_run_dir", path)?;
        api.call_method1("set_global_report_state", (&state,))?;
        let r = Run {
            state,
            tools,
            api,
            previous,
            temp,
        };
        test(&r)
    })
}

impl<'p> Run<'p> {
    fn add(
        &self,
        title: &str,
        severity: &str,
        fields: &[(&str, &str)],
        cvss: Option<f64>,
    ) -> PyResult<()> {
        let kw = PyDict::new(self.state.py());
        kw.set_item("target", "t")?;
        for (k, v) in fields {
            kw.set_item(k, v)?;
        }
        if let Some(score) = cvss {
            kw.set_item("cvss", score)?;
        }
        self.state
            .call_method("add_vulnerability_report", (title, severity), Some(&kw))?;
        Ok(())
    }
    fn seed(&self) -> PyResult<()> {
        self.add(
            JS,
            "medium",
            &[
                ("description", "q reflects unencoded input."),
                ("target", "https://app.example.com"),
                ("endpoint", "/search"),
                ("method", "GET"),
                ("cwe", "CWE-79"),
                ("agent_name", "XSS Agent"),
            ],
            Some(6.1),
        )?;
        self.add(
            SQL,
            "critical",
            &[
                ("description", "Login parameter is injectable."),
                ("target", "https://app.example.com"),
                ("endpoint", "/api/login"),
                ("cwe", "CWE-89"),
                ("agent_name", "SQLi Agent"),
            ],
            Some(9.8),
        )?;
        self.add(
            DEP,
            "high",
            &[
                ("description", "Command injection via template."),
                ("target", "repo/package.json"),
                ("cve", "CVE-2021-23337"),
                ("finding_class", "dependency_cve"),
            ],
            Some(7.2),
        )
    }
    fn list(&self, filters: &[(&str, &str)], details: bool) -> PyResult<Obj<'p>> {
        let py = self.state.py();
        let kw = PyDict::new(py);
        for key in ["severity", "finding_class", "target", "search"] {
            kw.set_item(key, py.None())?;
        }
        for (k, v) in filters {
            kw.set_item(k, v)?;
        }
        kw.set_item("include_details", details)?;
        self.tools.call_method("_do_list_reports", (), Some(&kw))
    }
    fn get(&self, id: &str, caller: Option<&str>) -> PyResult<Obj<'p>> {
        self.tools.call_method1("_do_get_report", (id, caller))
    }
}
fn titles(result: &Obj<'_>) -> PyResult<Vec<String>> {
    result
        .get_item("reports")?
        .try_iter()?
        .map(|r| r?.get_item("title")?.extract())
        .collect()
}

#[test]
fn empty_and_unavailable_are_distinct() -> PyResult<()> {
    run(|r| {
        let empty = r.list(&[], false)?;
        assert!(empty.get_item("success")?.is_truthy()?);
        assert_eq!(empty.get_item("reports")?.len()?, 0);
        assert!(empty.get_item("total_count")?.eq(0)?);
        assert_eq!(empty.get_item("severity_counts")?.len()?, 0);
        assert!(!empty.contains("warning")?);
        assert!(!r.get("   ", None)?.get_item("success")?.is_truthy()?);
        r.api
            .call_method1("set_global_report_state", (r.api.py().None(),))?;
        let missing = r.list(&[], false)?;
        assert!(missing.get_item("success")?.is_truthy()?);
        assert_eq!(missing.get_item("reports")?.len()?, 0);
        assert!(missing.contains("warning")?);
        let report = r.get("vuln-0001", None)?;
        assert!(!report.get_item("success")?.is_truthy()?);
        assert!(report.get_item("report")?.is_none());
        Ok(())
    })
}

#[test]
fn compact_order_and_detail_fields() -> PyResult<()> {
    run(|r| {
        r.seed()?;
        let result = r.list(&[], false)?;
        assert!(result.get_item("success")?.is_truthy()?);
        assert!(result.get_item("total_count")?.eq(3)?);
        assert_eq!(titles(&result)?, [SQL, DEP, JS]);
        let counts = result.get_item("severity_counts")?;
        assert_eq!(counts.len()?, 3);
        for k in ["critical", "high", "medium"] {
            assert!(counts.get_item(k)?.eq(1)?);
        }
        let first = result.get_item("reports")?.get_item(0)?;
        assert!(first.contains("description_preview")?);
        for key in ["evidence", "description", "poc_script_code"] {
            assert!(!first.contains(key)?);
        }
        let full = r
            .list(&[("severity", "medium")], true)?
            .get_item("reports")?
            .get_item(0)?;
        assert!(full
            .get_item("description")?
            .eq("q reflects unencoded input.")?);
        assert!(!full.contains("description_preview")?);
        Ok(())
    })
}

#[test]
fn case_insensitive_filters_and_combined_search() -> PyResult<()> {
    run(|r| {
        r.seed()?;
        for severity in ["CRITICAL", "Critical", "critical"] {
            let result = r.list(&[("severity", severity)], false)?;
            assert_eq!(titles(&result)?, [SQL]);
            assert!(result.get_item("filtered_count")?.eq(1)?);
            assert!(result.get_item("total_count")?.eq(3)?);
        }
        for filters in [
            vec![("finding_class", "Dependency_CVE")],
            vec![("finding_class", "dependency_cve")],
            vec![("search", "lodash")],
            vec![
                ("severity", "high"),
                ("finding_class", "dependency_cve"),
                ("target", "package.json"),
                ("search", "lodash"),
            ],
        ] {
            let result = r.list(&filters, false)?;
            assert_eq!(titles(&result)?, [DEP]);
            assert!(result.get_item("filtered_count")?.eq(1)?);
            assert!(result
                .get_item("reports")?
                .get_item(0)?
                .get_item("cve")?
                .eq("CVE-2021-23337")?);
        }
        assert_eq!(titles(&r.list(&[("target", "/api/login")], false)?)?, [SQL]);
        assert_eq!(
            titles(&r.list(&[("target", "APP.EXAMPLE.COM")], false)?)?,
            [SQL, JS]
        );
        assert_eq!(
            titles(&r.list(&[("search", "INJECTION")], false)?)?,
            [SQL, DEP]
        );
        let none = r.list(&[("search", "nonexistent-xyz")], false)?;
        assert!(none.get_item("success")?.is_truthy()?);
        assert!(none.get_item("filtered_count")?.eq(0)?);
        assert!(none.get_item("total_count")?.eq(3)?);
        assert_eq!(none.get_item("reports")?.len()?, 0);
        Ok(())
    })
}

#[test]
fn invalid_filters_and_null_spellings() -> PyResult<()> {
    run(|r| {
        let result = r.list(&[("severity", "spicy"), ("finding_class", "bogus")], false)?;
        assert!(!result.get_item("success")?.is_truthy()?);
        let errors = result
            .get_item("errors")?
            .extract::<Vec<String>>()?
            .join(" ");
        assert!(errors.contains("severity") && errors.contains("finding_class"));
        r.seed()?;
        let all = r.list(&[], false)?;
        assert!(all.get_item("filtered_count")?.eq(3)?);
        for null in ["null", "none", "NULL", " None ", "undefined", "nil"] {
            let fields = ["severity", "finding_class", "target", "search"].map(|k| (k, null));
            assert!(r.list(&fields, false)?.eq(&all)?);
        }
        Ok(())
    })
}

#[test]
fn lookups_leave_state_unchanged() -> PyResult<()> {
    run(|r| {
        r.seed()?;
        let before = r
            .state
            .py()
            .import("copy")?
            .call_method1("deepcopy", (r.state.getattr("vulnerability_reports")?,))?;
        r.list(&[], true)?;
        r.get("vuln-0001", None)?;
        let found = r.get("vuln-0002", None)?;
        assert!(found.get_item("success")?.is_truthy()?);
        let row = found.get_item("report")?;
        assert!(row.get_item("title")?.eq(SQL)?);
        assert!(row.get_item("cwe")?.eq("CWE-89")?);
        let missing = r.get("vuln-9999", None)?;
        assert!(!missing.get_item("success")?.is_truthy()?);
        assert!(missing.get_item("report")?.is_none());
        assert!(r.state.getattr("vulnerability_reports")?.eq(before)?);
        Ok(())
    })
}

#[test]
fn ownership_visible_only_to_the_author() -> PyResult<()> {
    run(|r| {
        r.add(
            "Mine",
            "high",
            &[("agent_id", "agent-1"), ("agent_name", "Agent One")],
            None,
        )?;
        r.add(
            "Theirs",
            "low",
            &[("agent_id", "agent-2"), ("agent_name", "Agent Two")],
            None,
        )?;
        let result = r.list(&[("caller_agent_id", "agent-1")], false)?;
        assert_eq!(titles(&result)?, ["Mine", "Theirs"]);
        let rows = result.get_item("reports")?;
        let mine = rows.get_item(0)?;
        assert!(mine.get_item("by_you")?.is_truthy()?);
        assert!(mine.get_item("agent_name")?.eq("Agent One")?);
        let other = rows.get_item(1)?;
        assert!(!other.contains("by_you")?);
        assert!(other.get_item("agent_name")?.eq("Agent Two")?);
        let unmarked = r.list(&[], false)?.get_item("reports")?;
        for entry in unmarked.try_iter()? {
            assert!(!entry?.contains("by_you")?);
        }
        let own = r.get("vuln-0001", Some("agent-1"))?.get_item("report")?;
        assert!(own.get_item("by_you")?.is_truthy()?);
        assert!(!r
            .get("vuln-0001", Some("agent-9"))?
            .get_item("report")?
            .contains("by_you")?);
        Ok(())
    })
}

#[test]
fn truncation_and_empty_severity_bucket() -> PyResult<()> {
    run(|r| {
        r.add("Long", "low", &[("description", &"A".repeat(400))], None)?;
        let result = r.list(&[], false)?;
        let preview = result
            .get_item("reports")?
            .get_item(0)?
            .get_item("description_preview")?
            .extract::<String>()?;
        assert!(preview.ends_with("...") && preview.len() <= 284);
        r.add("B", "critical", &[], None)?;
        r.add("C", "", &[], None)?;
        let counts = r.list(&[], false)?.get_item("severity_counts")?;
        let keys = PyList::new(r.state.py(), ["critical", "low", "none"])?;
        assert!(counts.cast::<PyDict>()?.keys().eq(keys)?);
        Ok(())
    })
}

#[test]
fn public_descriptions_explain_access() -> PyResult<()> {
    Python::attach(|py| {
        let tools = py.import("strix.tools.reporting.tool")?;
        let list = tools
            .getattr("list_reports")?
            .getattr("description")?
            .extract::<String>()?;
        assert!(list.contains("get_report"));
        let list = list.to_lowercase();
        assert!(list.contains("read-only"));
        assert!(list.contains("orchestrator") || list.contains("root agent"));
        assert!(tools
            .getattr("get_report")?
            .getattr("description")?
            .extract::<String>()?
            .to_lowercase()
            .contains("read-only"));
        Ok(())
    })
}
