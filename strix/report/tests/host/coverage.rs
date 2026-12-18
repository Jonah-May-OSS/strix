use super::*;

#[test]
fn coverage_tracks_the_installed_catalog_and_redacts_evidence() {
    host(|py, _| {
        let coverage = py.import("strix.report.coverage")?;
        let installed = value(&coverage.call_method0("get_available_skills")?)?;
        let names: std::collections::BTreeSet<_> = installed["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap())
            .collect();
        let phrases: Value = serde_json::from_str(include_str!(
            "../../../../reporting/src/coverage_phrases.json"
        ))
        .unwrap();
        assert_eq!(
            names,
            phrases
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect()
        );
        let source = mock(
            py,
            &kw!(py, "return_value" => obj(py,json!({"vulnerabilities":[{"name":"idor"},{"name":"new_class"}]}))?),
        )?;
        let _patch = replace(&coverage, "get_available_skills", &source)?;
        let snap = coverage.call_method(
            "coverage_snapshot",
            (),
            Some(&kw!(py, "entries" => PyList::empty(py), "exit_reason" => "completed")),
        )?;
        assert_eq!(
            value(&snap)?,
            json!({"entries":[],"exit_reason":"completed","risk_skills":["idor","new_class"]})
        );
        let graph = obj(
            py,
            json!({"statuses":{"a":"completed"},"metadata":{"a":{"skills":["idor"],"task":"private task"}}}),
        )?;
        let rows = obj(
            py,
            json!([{"surface":"Example","risk_area":"BOLA","outcome":"needs_follow_up","evidence":"private evidence"}]),
        )?;
        let (_watch, spy) = monitor(
            &py.import("strix.report.writer")?.getattr("_records")?,
            "exchange",
        )?;
        let summary = value(&coverage.call_method1("coverage_summary", (graph, rows))?)?;
        assert_eq!(summary["coverage_outcomes"], json!({"needs_follow_up":1}));
        assert_eq!(
            summary["unresolved_surfaces"],
            json!([{"surface":"Example","risk_area":"BOLA"}])
        );
        assert!(summary.get("coverage_gaps").is_none());
        let frames = calls(&spy)?;
        assert_eq!(frames.len(), 1);
        assert!(!String::from_utf8_lossy(&frames[0]).contains("private"));
        Ok(())
    })
}
