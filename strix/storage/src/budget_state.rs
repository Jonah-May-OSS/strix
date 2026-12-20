//! Budget and operator flags persisted by the run snapshot. The operator's
//! own hold stays distinct from a provider-imposed pause. Python retains
//! the callback references so cycles remain visible to its garbage collector.
use super::*;

#[pyclass(subclass, module = "strix.storage")]
#[derive(Default)]
pub(super) struct BudgetState {
    #[pyo3(get, set)]
    _budget_stopped: bool,
    #[pyo3(get, set)]
    _reserve_stopped: bool,
    #[pyo3(get, set)]
    _budget_paused: bool,
    #[pyo3(get, set)]
    _operator_paused: bool,
    #[pyo3(get, set)]
    _operator_hold: bool,
    #[pyo3(get, set)]
    _resume_epoch: u64,
    #[pyo3(get, set)]
    _pause_reason: Option<String>,
    #[pyo3(get, set)]
    _pause_detail: Option<String>,
    #[pyo3(get, set)]
    _budget_policy: String,
}

#[pymethods]
impl BudgetState {
    #[new]
    fn new() -> Self {
        Self {
            _budget_policy: "stop".into(),
            ..Self::default()
        }
    }
    #[getter]
    fn budget_stopped(&self) -> bool {
        self._budget_stopped
    }
    #[getter]
    fn reserve_stopped(&self) -> bool {
        self._reserve_stopped
    }
    #[getter]
    fn budget_paused(&self) -> bool {
        self._budget_paused
    }
    #[getter]
    fn operator_paused(&self) -> bool {
        self._operator_paused
    }
    #[getter]
    fn operator_hold(&self) -> bool {
        self._operator_hold
    }
    #[getter]
    fn resume_epoch(&self) -> u64 {
        self._resume_epoch
    }
    #[getter]
    fn pause_reason(&self) -> Option<String> {
        self._pause_reason.clone()
    }
    #[getter]
    fn pause_detail(&self) -> Option<String> {
        self._pause_detail.clone()
    }
    #[getter]
    fn budget_policy(&self) -> String {
        self._budget_policy.clone()
    }

    fn set_budget_policy(&mut self, policy: String) {
        self._budget_policy = policy;
    }
    fn set_budget_extender(slf: &Bound<'_, Self>, extend: &Obj<'_>) -> PyResult<()> {
        slf.setattr("_extend_budget", extend)
    }
    fn set_budget_limit_setter(slf: &Bound<'_, Self>, setter: &Obj<'_>) -> PyResult<()> {
        slf.setattr("_set_budget_limit", setter)
    }
}

#[test]
fn operator_hold_is_distinct_from_provider_pause() -> PyResult<()> {
    Python::attach(|py| {
        let state = Bound::new(py, BudgetState::new())?;
        assert!(state.getattr("budget_policy")?.eq("stop")?);
        state.setattr("_operator_paused", true)?;
        state.setattr("_pause_reason", "quota")?;
        assert!(!state.getattr("operator_hold")?.is_truthy()?);
        state.setattr("_operator_hold", true)?;
        state.setattr("_pause_reason", py.None())?;
        assert!(state.getattr("operator_hold")?.is_truthy()?);
        assert!(state.setattr("budget_paused", false).is_err());
        Ok(())
    })
}
