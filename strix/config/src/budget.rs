//! Cost limits and warning thresholds used by usage reporting.
use pyo3::{exceptions::PyValueError, prelude::*};

const RESERVE: f64 = 0.90;

#[pyfunction]
fn _validate_budget(max_budget_usd: Option<f64>) -> PyResult<()> {
    if max_budget_usd.is_some_and(|amount| !amount.is_finite() || amount <= 0.0) {
        return Err(PyValueError::new_err(
            "max_budget_usd must be a finite number greater than 0",
        ));
    }
    Ok(())
}

#[pyfunction(signature=(cost,max_budget_usd,*,interactive,budget_policy="stop"))]
fn recomputed_budget_flags(
    cost: f64,
    max_budget_usd: Option<f64>,
    interactive: bool,
    budget_policy: &str,
) -> (bool, bool) {
    match max_budget_usd {
        Some(limit) if !interactive && budget_policy != "pause" => {
            (cost >= limit, cost >= limit * RESERVE)
        }
        _ => (false, false),
    }
}

#[pyfunction]
fn _crossed_stage(fraction: f64, bands: Vec<f64>) -> Option<usize> {
    bands.iter().rposition(|band| fraction >= *band)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("_SUBAGENT_BUDGET_RESERVE", RESERVE)?;
    m.add_function(wrap_pyfunction!(_validate_budget, m)?)?;
    m.add_function(wrap_pyfunction!(recomputed_budget_flags, m)?)?;
    m.add_function(wrap_pyfunction!(_crossed_stage, m)?)
}

#[test]
fn budget_boundaries_and_exemptions() {
    assert_eq!(
        recomputed_budget_flags(9.0, Some(10.0), false, "stop"),
        (false, true)
    );
    assert_eq!(
        recomputed_budget_flags(10.0, Some(10.0), false, "stop"),
        (true, true)
    );
    assert_eq!(
        recomputed_budget_flags(10.0, Some(10.0), true, "stop"),
        (false, false)
    );
    assert_eq!(
        recomputed_budget_flags(10.0, Some(10.0), false, "pause"),
        (false, false)
    );
    assert_eq!(_crossed_stage(0.85, vec![0.7, 0.85, 0.95]), Some(1));
}
