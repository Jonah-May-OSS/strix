//! Cost limits and warning thresholds used by usage reporting.
use pyo3::{exceptions::PyValueError, prelude::*};

const RESERVE: f64 = 0.90;
const LABELS: [&str; 3] = ["NOTICE", "URGENT", "CRITICAL"];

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
    band(fraction, &bands)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    register_errors(m)?;
    m.add_class::<CostBudget>()?;
    m.add_class::<UsageAccounting>()?;
    m.add("_SUBAGENT_BUDGET_RESERVE", RESERVE)?;
    m.add_function(wrap_pyfunction!(_validate_budget, m)?)?;
    m.add_function(wrap_pyfunction!(recomputed_budget_flags, m)?)?;
    m.add_function(wrap_pyfunction!(_crossed_stage, m)?)
}

#[pyfunction(signature=(owner,message,*,resume_epoch=0,operator_pause=false))]
fn init_pause(
    owner: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    resume_epoch: u64,
    operator_pause: bool,
) -> PyResult<()> {
    owner
        .py()
        .get_type::<pyo3::exceptions::PyRuntimeError>()
        .call_method1("__init__", (owner, message))?;
    owner.setattr("resume_epoch", resume_epoch)?;
    owner.setattr("operator_pause", operator_pause)
}

// Retain the original public module for exception matching and pickling.
// Registration must not import the SDK while loading profile settings.
fn register_errors(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let base = py.get_type::<pyo3::exceptions::PyRuntimeError>();
    for (name, doc) in [
        (
            "BudgetExceededError",
            "Raised when the accumulated LLM cost reaches the configured budget.",
        ),
        (
            "SubagentBudgetReservedError",
            "Raised when a sub-agent reaches the budget reserve.",
        ),
        (
            "BudgetPausedError",
            "The pause records the current resume epoch so a concurrent resume cannot be missed.",
        ),
    ] {
        let attrs = pyo3::types::PyDict::new(py);
        attrs.set_item("__module__", "strix.core.hooks")?;
        attrs.set_item("__doc__", doc)?;
        if name == "BudgetPausedError" {
            attrs.set_item(
                "__init__",
                py.import("functools")?
                    .call_method1("partialmethod", (wrap_pyfunction!(init_pause, m)?,))?,
            )?;
        }
        m.add(name, base.get_type().call1((name, (&base,), attrs))?)?;
    }
    Ok(())
}

#[test]
fn pause_preserves_message_and_epoch() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "budget")?;
        register_errors(&m)?;
        let opts = pyo3::types::PyDict::new(py);
        opts.set_item("resume_epoch", 17)?;
        opts.set_item("operator_pause", true)?;
        let pause = m.call_method("BudgetPausedError", ("held",), Some(&opts))?;
        assert!(pause.is_instance_of::<pyo3::exceptions::PyRuntimeError>());
        assert!(pause.getattr("args")?.eq(("held",))?);
        assert!(pause.getattr("resume_epoch")?.eq(17)?);
        assert!(pause.getattr("operator_pause")?.is_truthy()?);
        assert!(!m
            .call_method1("BudgetPausedError", ("cap",))?
            .getattr("operator_pause")?
            .is_truthy()?);
        Ok(())
    })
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

/// The extension step remains the initial limit even after a replacement.
/// Deferred pauses are checked before the next paid call, not at settlement.
#[pyclass(module = "strix.config")]
struct CostBudget {
    #[pyo3(get)]
    limit: Option<f64>,
    step: Option<f64>,
    #[pyo3(get)]
    interactive: bool,
    #[pyo3(get)]
    policy: String,
    #[pyo3(get)]
    max_turns: Option<i64>,
}

const NORMAL_BANDS: [f64; 3] = [0.70, 0.85, 0.95];
const RESERVED_BANDS: [f64; 3] = [0.75, 0.80, 0.85];

fn band(fraction: f64, bands: &[f64]) -> Option<usize> {
    bands.iter().rposition(|threshold| fraction >= *threshold)
}

type Object<'p> = Bound<'p, PyAny>;
fn hooks(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.core.hooks")
}

/// The SDK owns hook dispatch. Keep the cost ledger and tool clocks on the
/// same instance so concurrent reports never share their start timestamps.
#[pyclass(module = "strix.config", subclass)]
struct UsageAccounting {
    #[pyo3(get)]
    _budget: Py<CostBudget>,
    model: String,
    timings: bool,
    starts: Py<pyo3::types::PyDict>,
}

#[pymethods]
impl UsageAccounting {
    #[new]
    #[pyo3(signature=(*,model,max_budget_usd=None,max_turns=None,interactive=false,budget_policy="stop",record_tool_timings=false))]
    fn new(
        py: Python<'_>,
        model: String,
        max_budget_usd: Option<f64>,
        max_turns: Option<i64>,
        interactive: bool,
        budget_policy: &str,
        record_tool_timings: bool,
    ) -> PyResult<Self> {
        let budget = CostBudget::new(max_budget_usd, max_turns, interactive, budget_policy)?;
        Ok(Self {
            _budget: Py::new(py, budget)?,
            model,
            timings: record_tool_timings,
            starts: pyo3::types::PyDict::new(py).unbind(),
        })
    }

    #[getter]
    fn max_budget_usd(&self, py: Python<'_>) -> Option<f64> {
        self._budget.borrow(py).limit
    }
    #[getter]
    fn budget_policy(&self, py: Python<'_>) -> String {
        self._budget.borrow(py).policy.clone()
    }
    fn set_max_budget_usd(&self, py: Python<'_>, max_budget_usd: Option<f64>) -> PyResult<()> {
        self._budget.try_borrow_mut(py)?.replace(max_budget_usd)
    }
    fn extend_budget(&self, py: Python<'_>) -> PyResult<()> {
        self._budget.try_borrow_mut(py)?.extend();
        Ok(())
    }

    #[pyo3(signature=(context, agent, tool))]
    async fn on_tool_start(
        slf: Py<Self>,
        context: Py<PyAny>,
        agent: Py<PyAny>,
        tool: Py<PyAny>,
    ) -> PyResult<()> {
        let _ = (agent, tool);
        Python::attach(|py| {
            let owner = slf.borrow(py);
            if owner.timings {
                hooks(py)?.call_method1("begin_timing", (&owner.starts, context))?;
            }
            Ok(())
        })
    }

    async fn on_tool_end(
        slf: Py<Self>,
        context: Py<PyAny>,
        agent: Py<PyAny>,
        tool: Py<PyAny>,
        result: Py<PyAny>,
    ) -> PyResult<()> {
        let _ = (agent, result);
        Python::attach(|py| {
            hooks(py)?.call_method1("finish_timing", (&slf.borrow(py).starts, context, tool))?;
            Ok(())
        })
    }

    async fn on_llm_start(
        slf: Py<Self>,
        context: Py<PyAny>,
        agent: Py<PyAny>,
        system_prompt: Py<PyAny>,
        input_items: Py<PyAny>,
    ) -> PyResult<()> {
        let _ = (agent, system_prompt);
        Python::attach(|py| {
            let budget = slf.borrow(py)._budget.clone_ref(py);
            let (budget, context, items) =
                (budget.bind(py), context.bind(py), input_items.bind(py));
            // Hard stops must propagate even if advisory notices fail.
            CostBudget::before_request(budget, context)?;
            let result = CostBudget::warn_turns(budget, context, items)
                .and_then(|_| Self::_maybe_warn_soft_turn_limit(slf.bind(py), context, items))
                .and_then(|_| CostBudget::warn_cost(budget, context, items));
            if let Err(err) = result {
                if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
                    return Err(err);
                }
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item("exc_info", err.value(py))?;
                hooks(py)?.getattr("logger")?.call_method(
                    "exception",
                    ("budget/turn warning injection failed",),
                    Some(&kwargs),
                )?;
            }
            Ok(())
        })
    }

    /// Issue soft notices ten turns early and every fifth turn from the limit.
    fn _maybe_warn_soft_turn_limit(
        slf: &Bound<'_, Self>,
        context: &Object<'_>,
        input_items: &Object<'_>,
    ) -> PyResult<()> {
        let py = slf.py();
        let data = context.getattr("context")?;
        let get = py.import("builtins")?.getattr("getattr")?;
        let usage = get.call1((context, "usage", py.None()))?;
        let requests = get.call1((usage, "requests", py.None()))?;
        let limit = data.call_method1("get", (hooks(py)?.getattr("TURN_LIMIT_KEY")?,))?;
        if !requests.is_instance_of::<pyo3::types::PyInt>()
            || !limit.is_instance_of::<pyo3::types::PyInt>()
        {
            return Ok(());
        }
        let turns_used = requests.extract::<i64>()? as i128 + 1;
        let limit = limit.extract::<i64>()? as i128;
        let delta = turns_used - limit;
        if delta != -10 && (delta < 0 || delta % 5 != 0) {
            return Ok(());
        }
        let finish_tool = hooks(py)?.call_method1("subagent_finish_tool", (&data,))?;
        let content = if delta == -10 {
            format!("[NOTICE] You have used {turns_used} of your {limit}-turn limit. Start wrapping up: take only the steps you still need to answer your task, then call {finish_tool}. You may go past the limit only while you are still making real progress.")
        } else {
            format!("[NOTICE] You have used {turns_used} turns, past your {limit}-turn limit. Call {finish_tool} now with what you have, listing anything unresolved in open_items, unless your next steps are clearly making progress on your task.")
        };
        hooks(py)?.getattr("logger")?.call_method1(
            "info",
            (
                "Turn-limit notice for agent %s: turn %d, limit %d",
                data.call_method1("get", ("agent_id",))?,
                turns_used,
                limit,
            ),
        )?;
        let notice = pyo3::types::PyDict::new(py);
        notice.set_item("role", "user")?;
        notice.set_item("content", content)?;
        input_items.call_method1("append", (notice,))?;
        Ok(())
    }

    async fn on_llm_end(
        slf: Py<Self>,
        context: Py<PyAny>,
        agent: Py<PyAny>,
        response: Py<PyAny>,
    ) -> PyResult<()> {
        Python::attach(|py| {
            let owner = slf.borrow(py);
            owner._budget.call_method1(
                py,
                "record_usage",
                (context, agent, response, &owner.model),
            )?;
            Ok(())
        })
    }
}

fn pause(coordinator: &Object<'_>, message: &str, operator: bool) -> PyResult<PyErr> {
    let py = coordinator.py();
    let opts = pyo3::types::PyDict::new(py);
    if !coordinator.is_none() {
        opts.set_item("resume_epoch", coordinator.getattr("resume_epoch")?)?;
    }
    opts.set_item("operator_pause", operator)?;
    Ok(PyErr::from_value(hooks(py)?.call_method(
        "BudgetPausedError",
        (message,),
        Some(&opts),
    )?))
}

fn append_notice(
    context: &Object<'_>,
    items: &Object<'_>,
    warning: Option<(usize, String)>,
) -> PyResult<()> {
    if let Some((stage, notice)) = warning {
        let py = context.py();
        let suffix = hooks(py)?.call_method1("_wrapup_directive", (context, stage))?;
        let item = pyo3::types::PyDict::new(py);
        item.set_item("role", "user")?;
        item.set_item("content", format!("{notice} {suffix}"))?;
        items.call_method1("append", (item,))?;
    }
    Ok(())
}

#[pymethods]
impl CostBudget {
    /// Operator holds override all policies. A deferred budget compares only
    /// settled costs and never charges requests already in flight twice.
    fn before_request(slf: &Bound<'_, Self>, context: &Object<'_>) -> PyResult<()> {
        let py = slf.py();
        let m = hooks(py)?;
        let data = context.getattr("context")?;
        let coordinator = m.call_method1("coordinator_from_context", (&data,))?;
        let deferred = slf.borrow().policy == "pause";
        if !coordinator.is_none() {
            let operator = coordinator.getattr("operator_paused")?.is_truthy()?;
            if operator || (deferred && coordinator.getattr("budget_paused")?.is_truthy()?) {
                return Err(pause(
                    &coordinator,
                    "scan paused; waiting for the operator to resume",
                    operator,
                )?);
            }
        }
        if deferred && slf.borrow().limit.is_some() {
            let report = m.call_method0("get_global_report_state")?;
            if !report.is_none() {
                let spent = report.call_method0("get_total_llm_cost")?.extract()?;
                if let Some(message) = slf.borrow().pause_message(spent) {
                    return Err(pause(&coordinator, &message, false)?);
                }
            }
        }
        let key = m.getattr("LLM_TURN_KEY")?;
        let count = data.call_method1("get", (&key, 0))?;
        let next = py
            .import("builtins")?
            .call_method1("int", (count,))?
            .add(1)?;
        data.set_item(key, next)
    }

    fn warn_turns(slf: &Bound<'_, Self>, context: &Object<'_>, items: &Object<'_>) -> PyResult<()> {
        if slf.borrow().max_turns.is_none() {
            return Ok(());
        }
        let py = slf.py();
        let getattr = py.import("builtins")?.getattr("getattr")?;
        let usage = getattr.call1((context, "usage", py.None()))?;
        let requests = getattr.call1((usage, "requests", py.None()))?;
        let warning = slf.borrow().turn_notice(&requests)?;
        append_notice(context, items, warning)
    }

    fn warn_cost(slf: &Bound<'_, Self>, context: &Object<'_>, items: &Object<'_>) -> PyResult<()> {
        if slf.borrow().limit.is_none() || slf.borrow().policy == "pause" {
            return Ok(());
        }
        let report = hooks(slf.py())?.call_method0("get_global_report_state")?;
        if report.is_none() {
            return Ok(());
        }
        let cost = report.call_method0("get_total_llm_cost")?.extract()?;
        let root = context
            .getattr("context")?
            .call_method1("get", ("parent_id",))?
            .is_none();
        let warning = slf.borrow().cost_notice(cost, root);
        append_notice(context, items, warning)
    }

    fn record_usage(
        slf: &Bound<'_, Self>,
        context: &Object<'_>,
        agent: &Object<'_>,
        response: &Object<'_>,
        model: &str,
    ) -> PyResult<()> {
        let py = slf.py();
        let m = hooks(py)?;
        let report = m.call_method0("get_global_report_state")?;
        if report.is_none() {
            return Ok(());
        }
        let mut data = context.getattr("context")?;
        if !data.is_instance_of::<pyo3::types::PyDict>() {
            data = pyo3::types::PyDict::new(py).into_any();
        }
        m.call_method1(
            "record_response_usage",
            (
                &report,
                &data,
                agent,
                response,
                model,
                m.getattr("LLM_MODEL_KEY")?,
            ),
        )?;
        let root = data.call_method1("get", ("parent_id",))?.is_none();
        let reason = slf.borrow().settle(&report, root)?;
        if let Some((kind, message)) = reason {
            let error = match kind {
                "pause" => "BudgetPausedError",
                "reserve" => "SubagentBudgetReservedError",
                _ => "BudgetExceededError",
            };
            return Err(PyErr::from_value(m.call_method1(error, (message,))?));
        }
        Ok(())
    }

    #[new]
    fn new(
        max_budget_usd: Option<f64>,
        max_turns: Option<i64>,
        interactive: bool,
        budget_policy: &str,
    ) -> PyResult<Self> {
        _validate_budget(max_budget_usd)?;
        if max_turns.is_some_and(|value| value <= 0) {
            return Err(PyValueError::new_err(
                "max_turns must be a positive integer",
            ));
        }
        if !matches!(budget_policy, "stop" | "pause") {
            return Err(PyValueError::new_err(format!(
                "unknown budget_policy: '{budget_policy}'"
            )));
        }
        Ok(Self {
            limit: max_budget_usd,
            step: max_budget_usd,
            interactive,
            policy: budget_policy.into(),
            max_turns,
        })
    }

    fn replace(&mut self, limit: Option<f64>) -> PyResult<()> {
        _validate_budget(limit)?;
        self.limit = limit;
        Ok(())
    }

    fn extend(&mut self) {
        if let (Some(limit), Some(step)) = (self.limit, self.step) {
            self.limit = Some(limit + step);
        }
    }

    fn pause_message(&self, cost: f64) -> Option<String> {
        let limit = self.limit?;
        (cost >= limit).then(|| {
            format!(
                "Scan budget of ${limit:.2} reached (spent ${cost:.4}); \
                 pausing until the operator raises the limit"
            )
        })
    }

    fn stop_reason(&self, cost: f64, is_root: bool) -> Option<(&'static str, String)> {
        let limit = self.limit?;
        if self.policy == "pause" {
            return None;
        }
        if cost >= limit {
            return Some(if self.interactive {
                (
                    "pause",
                    format!(
                        "Scan budget of ${limit:.2} reached (spent ${cost:.4}); \
                         pausing until the user continues"
                    ),
                )
            } else {
                (
                    "stop",
                    format!("Token budget of ${limit:.2} exceeded (spent ${cost:.4})"),
                )
            });
        }
        if !self.interactive && !is_root && cost >= limit * RESERVE {
            let message = format!(
                "Sub-agent budget reserve reached: spent ${cost:.4} of ${limit:.2} \
                 (>= {:.0}% reserve); stopping this sub-agent so the root agent can finish the scan.",
                RESERVE * 100.0
            );
            return Some(("reserve", message));
        }
        None
    }

    fn cost_warning(&self, cost: f64, is_root: bool) -> Option<(usize, f64)> {
        let limit = self.limit?;
        if self.policy == "pause" {
            return None;
        }
        let bands = if self.interactive || is_root {
            &NORMAL_BANDS
        } else {
            &RESERVED_BANDS
        };
        let stage = band(cost / limit, bands)?;
        Some((stage, 100.0 * cost / limit))
    }

    fn turn_notice(&self, requests: &Bound<'_, PyAny>) -> PyResult<Option<(usize, String)>> {
        let Some((stage, used, remaining, percent)) = self.turn_warning(requests)? else {
            return Ok(None);
        };
        let limit = self.max_turns.expect("turn_warning requires a limit");
        let label = LABELS[stage];
        Ok(Some((
            stage,
            format!(
                "[{label}] Turn budget: {used}/{limit} used ({percent:.0}%). \
             About {remaining} turn(s) remain before this agent is force-stopped and any \
             in-progress work is discarded."
            ),
        )))
    }

    fn cost_notice(&self, cost: f64, is_root: bool) -> Option<(usize, String)> {
        let limit = self.limit?;
        let (stage, percent) = self.cost_warning(cost, is_root)?;
        let label = LABELS[stage];
        let reserve = RESERVE * 100.0;
        let policy = if self.interactive {
            "when it is reached all agents are paused until the user chooses to continue."
                .to_owned()
        } else if is_root {
            format!("when it is reached the whole scan is stopped immediately, and sub-agents are stopped at \
                {reserve:.0}% to reserve the remainder for your final report.")
        } else {
            format!(
                "sub-agents are stopped at {reserve:.0}% to leave the remainder for the root \
                agent's final report."
            )
        };
        Some((
            stage,
            format!(
                "[{label}] Scan cost budget: ${cost:.2}/${limit:.2} spent ({percent:.0}%). \
             This budget is shared across every agent in the scan; {policy}"
            ),
        ))
    }

    /// Deferred limits are checked before the next paid request.
    fn settle(
        &self,
        state: &Bound<'_, PyAny>,
        is_root: bool,
    ) -> PyResult<Option<(&'static str, String)>> {
        if self.policy == "pause" || self.limit.is_none() {
            return Ok(None);
        }
        let cost = state.call_method0("get_total_llm_cost")?.extract()?;
        Ok(self.stop_reason(cost, is_root))
    }
    fn turn_warning(
        &self,
        requests: &Bound<'_, PyAny>,
    ) -> PyResult<Option<(usize, i64, i64, f64)>> {
        let Some(limit) = self.max_turns else {
            return Ok(None);
        };
        if !requests.is_instance_of::<pyo3::types::PyInt>() {
            return Ok(None);
        }
        let used = requests.extract::<i64>()?.saturating_add(1);
        let stage = band(used as f64 / limit as f64, &NORMAL_BANDS);
        Ok(stage.map(|index| {
            (
                index,
                used,
                limit.saturating_sub(used).max(0),
                100.0 * used as f64 / limit as f64,
            )
        }))
    }
}

#[test]
fn changing_a_limit_retains_the_original_step_and_rejects_invalid_replacements() -> PyResult<()> {
    let mut budget = CostBudget::new(Some(10.), None, false, "stop")?;
    budget.replace(Some(3.))?;
    budget.extend();
    assert_eq!(budget.limit, Some(13.));
    assert!(budget.replace(Some(f64::NAN)).is_err());
    assert_eq!(budget.limit, Some(13.));
    budget.replace(None)?;
    budget.extend();
    assert_eq!(budget.limit, None);
    Ok(())
}

#[test]
fn settlement_distinguishes_deferred_pauses_and_reserve_thresholds() -> PyResult<()> {
    let budget = CostBudget::new(Some(10.), None, false, "stop")?;
    assert_eq!(budget.stop_reason(9., false).unwrap().0, "reserve");
    assert!(budget.stop_reason(9., true).is_none());
    assert_eq!(budget.stop_reason(10., false).unwrap().0, "stop");
    let interactive = CostBudget::new(Some(10.), None, true, "stop")?;
    assert!(interactive.stop_reason(9., false).is_none());
    assert_eq!(interactive.stop_reason(10., false).unwrap().0, "pause");
    let deferred = CostBudget::new(Some(10.), None, false, "pause")?;
    assert!(deferred.stop_reason(10., false).is_none());
    assert!(deferred.cost_warning(10., true).is_none());
    assert!(deferred.pause_message(10.).is_some());
    Ok(())
}

#[test]
fn notices_follow_policy_and_use_even_rounding() {
    let budget = CostBudget::new(Some(8.), Some(8), false, "stop").unwrap();
    let (_, text) = budget.cost_notice(7., false).unwrap();
    assert!(text.contains("spent (88%)") && text.contains("90%"));
    assert!(CostBudget::new(Some(8.), None, true, "pause")
        .unwrap()
        .cost_notice(8., true)
        .is_none());
    Python::attach(|py| {
        let requests = py
            .import("builtins")
            .unwrap()
            .call_method1("int", (6,))
            .unwrap();
        let (_, text) = budget.turn_notice(&requests).unwrap().unwrap();
        assert!(text.contains("7/8 used (88%)"));
    });
}
