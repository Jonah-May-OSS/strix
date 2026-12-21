//! SDK usage hooks. Accounting and stop/pause policy live in strix.config.
//! Keep the SDK base and report callbacks visible to integrations.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;

const PUBLIC: &[&str] = &[
    "FINISH_TOOL_KEY",
    "LLM_MODEL_KEY",
    "LLM_TURN_KEY",
    "SUBAGENT_TURN_LIMITS_KEY",
    "TURN_LIMIT_KEY",
    "BudgetExceededError",
    "BudgetPausedError",
    "BudgetPolicy",
    "ReportUsageHooks",
    "SubagentBudgetReservedError",
    "recomputed_budget_flags",
];

const ROOT: [&str; 3] = [
    concat!(
        "As the root agent, begin planning your wind-down of the whole scan: avoid ",
        "starting large new lines of investigation, and keep your required objectives on",
        " track so you can call {finish_tool} comfortably before the limit."
    ),
    concat!(
        "As the root agent, prioritize wrapping up the whole scan now: stop opening new ",
        "lines of investigation, close out only what is essential, and move toward ",
        "calling {finish_tool} to compile and deliver the final report."
    ),
    concat!(
        "As the root agent, STOP all other work on the whole scan and finish ",
        "immediately: secure your findings and call {finish_tool} now — anything left ",
        "unfinished when the limit is hit is discarded."
    ),
];
const CHILD: [&str; 3] = [
    concat!(
        "As a sub-agent, begin planning your wind-down: avoid starting large new ",
        "subtasks, and if you are close to a confirmed, validated vulnerability, drive ",
        "it to a result you can report."
    ),
    concat!(
        "As a sub-agent, prioritize wrapping up your task now: report any confirmed, ",
        "validated vulnerability, finish work that is nearly done rather than starting ",
        "anything new, and prepare to call {finish_tool}."
    ),
    concat!(
        "As a sub-agent, STOP all other work and finish immediately: report any ",
        "confirmed vulnerability right now and call {finish_tool} to hand your results ",
        "back to your parent before you are cut off."
    ),
];

#[pyfunction(pass_module)]
fn subagent_finish_tool<'p>(m: &Module<'p>, context: &Obj<'p>) -> PyResult<Obj<'p>> {
    let value = context.call_method1("get", (m.getattr("FINISH_TOOL_KEY")?,))?;
    if value.is_truthy()? {
        return Ok(value.str()?.into_any());
    }
    Ok(pyo3::types::PyString::new(m.py(), "agent_finish").into_any())
}

#[pyfunction(pass_module)]
fn finish_tool_name<'p>(m: &Module<'p>, context: &Obj<'p>) -> PyResult<Obj<'p>> {
    if !context.call_method1("get", ("parent_id",))?.is_none() {
        return m.call_method1("subagent_finish_tool", (context,));
    }
    let coordinator = m.call_method1("coordinator_from_context", (context,))?;
    if coordinator.is_none() {
        return Ok(pyo3::types::PyString::new(m.py(), "finish_scan").into_any());
    }
    coordinator.getattr("root_finish_tool")
}

/// Preserve the exact staged notices and custom finish names. Format only
/// after selecting a stage, using the SDK's normal negative indexing rules.
#[pyfunction(pass_module)]
fn _wrapup_directive<'p>(m: &Module<'p>, context: &Obj<'p>, stage: &Obj<'p>) -> PyResult<Obj<'p>> {
    let record = context.getattr("context")?;
    let root = record.call_method1("get", ("parent_id",))?.is_none();
    let messages = if root {
        "_ROOT_DIRECTIVES"
    } else {
        "_SUBAGENT_DIRECTIVES"
    };
    let template = m.getattr(messages)?.get_item(stage)?;
    let options = PyDict::new(m.py());
    options.set_item(
        "finish_tool",
        m.call_method1("finish_tool_name", (record,))?,
    )?;
    template.call_method("format", (), Some(&options))
}

fn usage_hooks<'p>(m: &Module<'p>, config: &Module<'p>) -> PyResult<Obj<'p>> {
    let py = m.py();
    // Resolve the parameterized SDK alias as a Python class statement would.
    let builtins = py.import("builtins")?;
    let data = py.get_type::<PyDict>().get_item((
        builtins.getattr("str")?,
        py.import("typing")?.getattr("Any")?,
    ))?;
    let sdk = m.getattr("RunHooks")?.get_item(data)?;
    let original = (config.getattr("UsageAccounting")?, sdk);
    let bases = py
        .import("types")?
        .call_method1("resolve_bases", (&original,))?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", m.name()?)?;
    attrs.set_item("__orig_bases__", original)?;
    attrs.set_item(
        "__doc__",
        "Persist SDK-native usage and warn/stop as turn and cost budgets are consumed.",
    )?;
    builtins.call_method1("type", ("ReportUsageHooks", bases, attrs))
}

#[pymodule(gil_used = true)]
fn hooks(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let config = py.import("strix.config")?;
    for name in [
        "BudgetExceededError",
        "SubagentBudgetReservedError",
        "BudgetPausedError",
        "_validate_budget",
        "recomputed_budget_flags",
        "_crossed_stage",
    ] {
        m.add(name, config.getattr(name)?)?;
    }
    for (module, names) in [
        ("agents.lifecycle", &["RunHooks"][..]),
        (
            "strix.core.agents",
            &["BudgetPolicy", "coordinator_from_context"],
        ),
        (
            "strix.report.state",
            &[
                "begin_timing",
                "finish_timing",
                "get_global_report_state",
                "record_response_usage",
            ],
        ),
    ] {
        let src = py.import(module)?;
        for &name in names {
            m.add(name, src.getattr(name)?)?;
        }
    }
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    for key in [
        "LLM_TURN_KEY",
        "SUBAGENT_TURN_LIMITS_KEY",
        "TURN_LIMIT_KEY",
        "LLM_MODEL_KEY",
        "FINISH_TOOL_KEY",
    ] {
        m.add(key, key.trim_end_matches("_KEY").to_ascii_lowercase())?;
    }
    m.add("_ROOT_DIRECTIVES", PyTuple::new(py, ROOT)?)?;
    m.add("_SUBAGENT_DIRECTIVES", PyTuple::new(py, CHILD)?)?;
    m.add_function(wrap_pyfunction!(subagent_finish_tool, m)?)?;
    m.add_function(wrap_pyfunction!(finish_tool_name, m)?)?;
    m.add_function(wrap_pyfunction!(_wrapup_directive, m)?)?;
    m.add("ReportUsageHooks", usage_hooks(m, &config)?)?;
    m.add("__all__", PyList::new(py, PUBLIC)?)
}

#[test]
fn warning_stages_have_matching_final_stop_notices() {
    assert_eq!(ROOT.len(), CHILD.len());
    for notices in [ROOT, CHILD] {
        assert!(notices[2].contains("STOP"));
        assert!(notices[2].contains("{finish_tool}"));
    }
}
