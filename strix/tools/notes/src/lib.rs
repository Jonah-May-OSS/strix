#[path = "../../record_bindings.rs"]
mod bindings;
use bindings::*;
use pyo3::{prelude::*, types::PyDict};

#[path = "../../ledger_bindings.rs"]
mod ledger;
use ledger::Author;

fn init(m: &Module<'_>) -> PyResult<()> {
    let store = m.getattr("_store")?;
    m.add("_notes_storage", store.getattr("records")?)?;
    m.add("_notes_lock", store.getattr("lock")?)?;
    for method in ["list_notes", "get_note", "update_note", "delete_note"] {
        m.add(format!("_{method}_impl").as_str(), store.getattr(method)?)?;
    }
    ledger::initialize(m, "note", "create_note", "_create_note_impl")
}

#[pyfunction(pass_module)]
fn dispatch<'p>(
    m: &Module<'p>,
    name: &str,
    ctx: &Obj<'p>,
    fields: &Bound<'p, PyDict>,
) -> PyResult<Obj<'p>> {
    let author = match name {
        "create_note" => Some(Author::Writer),
        "get_note" | "list_notes" => Some(Author::Reader),
        "update_note" | "delete_note" => None,
        _ => return Err(pyo3::exceptions::PyKeyError::new_err(name.to_owned())),
    };
    ledger::render(m, ctx, fields, &format!("_{name}_impl"), author)
}

#[pymodule(gil_used = true)]
fn notes(parent: &Module<'_>) -> PyResult<()> {
    let m = setup(parent, "notes")?;
    init(&m)?;
    expose(
        &m,
        "create_note",
        &[
            ("title", Field::Required),
            ("content", Field::Required),
            ("category", Field::General),
            ("tags", Field::Tags),
        ],
        r##"Document an observation, finding, methodology step, or research note.

Notes are visible to every agent in the same scan for the lifetime
of the run; they live in-memory only and are cleared when the
process exits. Each note records the agent that wrote it, so
``list_notes`` / ``get_note`` show the author (``agent_name``) and
flag your own notes with ``by_you``.

For actionable tasks, use ``todo`` instead — notes are for capturing
information, todos are for tracking work.

Categories:

- ``general`` — default, anything that doesn't fit elsewhere.
- ``findings`` — confirmed vulnerabilities or weaknesses (write
  these up promptly; you'll cite them when filing reports).
- ``methodology`` — what you tried, what worked, what didn't —
  useful for the final scan report.
- ``questions`` — open questions / things to come back to.
- ``plan`` — multi-step plans you want to track.
- ``wiki`` — long-form repository or target maps.

Tags are free-form (e.g. ``["sqli", "auth", "critical"]``) — useful
for later ``list_notes(tags=...)`` filtering.

Args:
    title: Short headline.
    content: Full note body. Markdown is preserved.
    category: One of the categories above. Default ``"general"``.
    tags: Optional free-form tags."##,
    )?;
    expose(
        &m,
        "list_notes",
        &[
            ("category", Field::OptionalText),
            ("tags", Field::Tags),
            ("search", Field::OptionalText),
            ("include_content", Field::Flag),
        ],
        r##"List existing notes — metadata-first by default.

Filters compose: passing ``category="findings"`` and
``tags=["sqli"]`` returns notes that are *both* in the findings
category AND have at least one of those tags.

By default each entry includes a ``content_preview`` (first 280
chars). Set ``include_content=True`` to get full bodies — useful
when you need to scan many notes; expensive in tokens for large
notes.

Each entry also carries the author (``agent_name``) and, for notes
you wrote yourself, ``by_you: true``.

Args:
    category: Filter by category.
    tags: Filter to notes that have any of these tags.
    search: Substring match against title and content.
    include_content: When False (default) entries have a preview;
        when True the full ``content`` is included."##,
    )?;
    expose(
        &m,
        "get_note",
        &[("note_id", Field::Required)],
        r##"Fetch one note by its 6-char ID. Returns the full content.

Args:
    note_id: Note id from ``create_note`` or a ``list_notes`` entry."##,
    )?;
    expose(
        &m,
        "update_note",
        &[
            ("note_id", Field::Required),
            ("title", Field::OptionalText),
            ("content", Field::OptionalText),
            ("tags", Field::Tags),
        ],
        r##"Update a note's title, content, or tags.

Pass ``None`` for any field you want left unchanged. Replacing
``content`` is a full overwrite — to append, fetch first with
``get_note``, concat, and pass the result.

Args:
    note_id: Target note's 6-char ID.
    title: New title, or ``None`` to keep.
    content: New content, or ``None`` to keep.
    tags: New tags list, or ``None`` to keep."##,
    )?;
    expose(
        &m,
        "delete_note",
        &[("note_id", Field::Required)],
        r##"Delete a note.

Args:
    note_id: Note id to delete."##,
    )?;
    publish(parent, &m)
}

#[test]
fn sdk_round_trip() -> PyResult<()> {
    Python::attach(|py| {
        let parent = PyModule::new(py, "test_notes")?;
        notes(&parent)?;
        let tools = parent.getattr("tools")?;
        let m = tools.cast_into::<PyModule>()?;

        let created = invoke(
            &m,
            "create_note",
            r#"{"title":"Draft","content":"Local text"}"#,
        )?;
        let id = created.get_item("note_id")?;
        let key = format!(r#"{{"note_id":"{id}"}}"#);
        let note = invoke(&m, "get_note", &key)?.get_item("note")?;
        assert!(note.get_item("by_you")?.is_truthy()?);
        assert!(note.get_item("category")?.eq("general")?);
        invoke(
            &m,
            "update_note",
            &format!(r#"{{"note_id":"{id}","title":"Final","tags":["docs"]}}"#),
        )?;
        let list = invoke(
            &m,
            "list_notes",
            r#"{"tags":["docs"],"include_content":true}"#,
        )?;
        let row = list.get_item("notes")?.get_item(0)?;
        assert!(row.get_item("title")?.eq("Final")?);
        assert!(row.get_item("content")?.eq("Local text")?);
        invoke(&m, "delete_note", &key)?;
        assert!(invoke(&m, "list_notes", "{}")?
            .get_item("notes")?
            .is_empty()?);

        Ok(())
    })
}
