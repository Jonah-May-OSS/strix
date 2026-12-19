//! Exercise both the scoring library and its error boundary.
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};

#[test]
fn absent_impact_is_informational_and_library_errors_propagate() -> PyResult<()> {
    Python::attach(|py| {
        let calc = py
            .import("strix.tools.reporting.tool")?
            .getattr("_calculate_cvss")?;
        let metrics = PyDict::new(py);
        for (key, value) in [
            ("attack_vector", "N"),
            ("attack_complexity", "L"),
            ("privileges_required", "N"),
            ("user_interaction", "N"),
            ("scope", "U"),
            ("confidentiality", "N"),
            ("integrity", "N"),
            ("availability", "N"),
        ] {
            metrics.set_item(key, value)?;
        }
        assert!(calc.call1((&metrics,))?.eq((
            0.0,
            "info",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
        ))?);
        metrics.set_item("confidentiality", "L")?;
        let patch = py
            .import("unittest.mock")?
            .call_method1("patch", ("cvss.CVSS3",))?;
        let broken = patch.call_method0("start")?;
        broken.setattr(
            "side_effect",
            py.get_type::<pyo3::exceptions::PyRuntimeError>(),
        )?;
        let result = calc.call1((metrics,));
        patch.call_method0("stop")?;
        let error = result.unwrap_err();
        assert!(error.is_instance_of::<PyValueError>(py));
        assert!(error.to_string().contains("Failed to calculate CVSS"));
        broken.call_method0("assert_called_once")?;
        Ok(())
    })
}
