#[path = "../../record_bindings.rs"]
mod bindings;
use bindings::*;
use pyo3::{prelude::*, types::PyDict};

#[path = "../../ledger_bindings.rs"]
mod ledger;
use ledger::Author;

fn init(m: &Module<'_>) -> PyResult<()> {
    let store = m.getattr("_store")?;
    let storage = m.getattr("storage")?;
    m.add("VALID_OUTCOMES", storage.getattr("VALID_OUTCOMES")?)?;
    m.add("_validate", storage.getattr("validate_coverage")?)?;
    for (alias, method) in [
        ("get_coverage_entries", "entries"),
        ("outcome_counts", "outcome_counts"),
        ("_update_impl", "update_entry"),
        ("_list_impl", "list_entries"),
    ] {
        m.add(alias, store.getattr(method)?)?;
    }
    ledger::initialize(m, "entry", "record_entry", "_record_impl")
}

#[pyfunction(pass_module)]
fn dispatch<'p>(
    m: &Module<'p>,
    name: &str,
    ctx: &Obj<'p>,
    fields: &Bound<'p, PyDict>,
) -> PyResult<Obj<'p>> {
    let (operation, author) = match name {
        "record_coverage" => ("_record_impl", Some(Author::Writer)),
        "update_coverage" => ("_update_impl", Some(Author::Writer)),
        "list_coverage" => ("_list_impl", Some(Author::Reader)),
        _ => return Err(pyo3::exceptions::PyKeyError::new_err(name.to_owned())),
    };
    ledger::render(m, ctx, fields, operation, author)
}

#[pymodule(gil_used = true)]
fn coverage(parent: &Module<'_>) -> PyResult<()> {
    let m = setup(parent, "coverage")?;
    init(&m)?;
    expose(
        &m,
        "record_coverage",
        &[
            ("surface", Field::Required),
            ("risk_area", Field::Required),
            ("outcome", Field::Required),
            ("evidence", Field::EmptyText),
        ],
        r##"Record that you reviewed a surface, and how that review closed.

A scan that only reports findings cannot answer the question every
client asks: *what did you actually check?* This tool captures that
negative space. Record an entry whenever you finish assessing a
surface for a risk — including (especially including) when you found
nothing.

Record coverage as you go, not in a batch at the end. Entries are
shared across every agent in the scan, and the root agent reconciles
them into the final report.

Coverage is not append-only bookkeeping: if this surface and risk
already have an entry — yours or another agent's — this call is
rejected and returns that entry's id, because two rows for one
surface leave the report showing a stale conclusion next to its
replacement. Call ``update_coverage`` on the id it hands you
instead. Resolving somebody else's ``needs_follow_up`` is exactly
that case.

**Outcomes** (pick exactly one):

- ``reported`` — you confirmed an issue and filed a report for it.
- ``no_issue_found`` — you tested this properly and found nothing.
- ``ruled_out`` — you had a specific candidate and disproved it. The
  ``evidence`` must name the control that makes it safe, at a
  location, and confirm it runs on every attacker-reachable path.
  "It looked fine" is not ``ruled_out``.
- ``not_applicable`` — this risk cannot apply here (e.g. no XML
  parsing on a surface, so no XXE). Say why in ``evidence``.
- ``needs_follow_up`` — plausible but unresolved: you could not
  confirm it and could not name a control that rules it out. This is
  a legitimate outcome. Use it rather than quietly dropping a
  candidate, and name the gap in ``evidence`` (missing credentials,
  service you could not start, unconfirmed reachability).

Never use ``no_issue_found`` or ``ruled_out`` to close something you
were simply unsure about — that is ``needs_follow_up``. Missing
information is not proof of safety.

Args:
    surface: What you reviewed — an endpoint, route, parameter,
        file, component, or host (e.g. ``"POST /api/orders/{id}"``,
        ``"src/auth/session.py"``, ``"admin dashboard"``).
    risk_area: What you were testing it for (e.g. ``"IDOR /
        object-level authorization"``, ``"SQL injection"``,
        ``"SSRF"``).
    outcome: One of ``reported`` / ``no_issue_found`` /
        ``ruled_out`` / ``not_applicable`` / ``needs_follow_up``.
    evidence: How you know. Required for ``ruled_out``,
        ``not_applicable``, and ``needs_follow_up``; recommended
        otherwise. Keep it to a sentence or two — name the control,
        the test performed, or the missing piece."##,
    )?;
    expose(
        &m,
        "update_coverage",
        &[
            ("entry_id", Field::Required),
            ("outcome", Field::Required),
            ("evidence", Field::EmptyText),
        ],
        r##"Change how an already-recorded surface closed.

Coverage is shared across the whole agent tree, and a surface's
state is not final when it is first written. Use this whenever
later work changes the answer:

- You picked up someone's ``needs_follow_up`` and resolved it —
  move it to ``reported``, ``ruled_out``, or ``no_issue_found``.
- You had the credentials or running service the original agent
  lacked, and could finally test it properly.
- You found the control that rules a candidate out, at a location,
  on every attacker-reachable path.
- You went the other way: something recorded ``no_issue_found`` or
  ``ruled_out`` turns out to be exploitable, or the control you see
  does not cover the path you found. Move it back.

The surface and risk area stay fixed — this is the same review,
reaching a different conclusion. Do not record a fresh entry for a
surface that already has one; that leaves a stale open item next to
its own resolution. Find the id with ``list_coverage`` (filter by
``surface``), then update it.

The previous outcome, evidence, and author are kept as history, so
the ledger still shows that the surface was once open and who
closed it.

Args:
    entry_id: The id of the entry to update, from ``list_coverage``.
    outcome: The new outcome — ``reported`` / ``no_issue_found`` /
        ``ruled_out`` / ``not_applicable`` / ``needs_follow_up``.
    evidence: How you know, now. Required for ``ruled_out``,
        ``not_applicable``, and ``needs_follow_up``. Say what
        changed, not just what you concluded — the reader needs to
        know why this closed differently the second time."##,
    )?;
    expose(
        &m,
        "list_coverage",
        &[
            ("outcome", Field::OptionalText),
            ("surface", Field::OptionalText),
        ],
        r##"List coverage entries recorded so far in this scan.

**For the orchestrator / root agent.** Use it to see which surfaces
have been assessed, spot gaps before finishing, and pull the
unresolved ``needs_follow_up`` rows into the final report. Leaf
agents should record their own coverage and get on with testing.

Returns each entry with its ``surface``, ``risk_area``, ``outcome``,
evidence preview, and the agent that recorded it, plus
``outcome_counts`` across the whole scan.

Args:
    outcome: Optional filter — one of ``reported`` /
        ``no_issue_found`` / ``ruled_out`` / ``not_applicable`` /
        ``needs_follow_up``. Filter on ``needs_follow_up`` before
        finishing the scan to see what is still open.
    surface: Optional case-insensitive substring filter on the
        surface name."##,
    )?;
    publish(parent, &m)
}

#[test]
fn sdk_round_trip() -> PyResult<()> {
    Python::attach(|py| {
        let parent = PyModule::new(py, "test_coverage")?;
        coverage(&parent)?;
        let tools = parent.getattr("tools")?;
        let m = tools.cast_into::<PyModule>()?;

        let created = invoke(
            &m,
            "record_coverage",
            r#"{"surface":"manual","risk_area":"sample","outcome":"no_issue_found","evidence":"local review"}"#,
        )?;
        let id = created.get_item("entry_id")?;
        invoke(
            &m,
            "update_coverage",
            &format!(
                r#"{{"entry_id":"{id}","outcome":"needs_follow_up","evidence":"incomplete"}} "#
            ),
        )?;
        let list = invoke(&m, "list_coverage", r#"{"outcome":"needs_follow_up"}"#)?;
        let entry = list.get_item("entries")?.get_item(0)?;
        assert!(entry.get_item("by_you")?.is_truthy()?);
        assert!(entry.get_item("entry_id")?.eq(id)?);

        Ok(())
    })
}
