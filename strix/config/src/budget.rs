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
    m.add_class::<CostBudget>()?;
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

#[pymethods]
impl CostBudget {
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
