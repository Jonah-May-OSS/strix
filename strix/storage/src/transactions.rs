//! Per-run stores. Hold the Python RLock across the entire transaction,
//! including disk I/O (which releases the GIL) and atomic replacement.
use super::*;
use pyo3::exceptions::{PyTypeError, PyValueError};
use std::sync::Mutex;

#[pyclass(frozen, module = "strix.storage")]
pub(super) struct RecordMirror {
    name: String,
    logger: Py<PyAny>,
    #[pyo3(get)]
    records: Py<PyDict>,
    #[pyo3(get)]
    lock: Py<PyAny>,
    // Only held for a path copy, never across a Python call or I/O.
    path: Mutex<Option<PathBuf>>,
}

impl RecordMirror {
    fn edit_document<'p>(
        &self,
        py: Python<'p>,
        target: Option<&str>,
        content: Option<&str>,
        author: Option<&str>,
        scope: Option<Vec<String>>,
        amend: bool,
    ) -> PyResult<Dict<'p>> {
        let (resolved, error) = document_keys::_resolve_target(py, target, scope)?;
        let Some(value) = resolved else {
            return documents::failure(py, error);
        };
        let (body, problem) = documents::validate_document(content.unwrap_or_default(), amend);
        if problem.is_some() {
            return documents::failure(py, problem);
        }
        let key = document_keys::_target_identity(py, &value)?;
        let result = documents::success(py, &key)?;
        if amend {
            let (count, error) = self.append_amendment(py, &key, &body, author)?;
            if error.is_some() {
                return documents::failure(py, error);
            }
            result.set_item("amendment_count", count)?;
            result.set_item("message", documents::AMENDED)?;
        } else {
            let folded = self.replace_document(py, &key, &body, author)?;
            result.set_item("amendments_cleared", folded)?;
            let mut message = String::from(documents::SAVED);
            if folded > 0 {
                message.push_str(&format!(" This replaced a model carrying {folded} amendment(s), which are now cleared - make sure what they said survives in the text you just wrote."));
            }
            result.set_item("message", message)?;
        }
        Ok(result)
    }

    fn locked<'p, T>(
        &self,
        py: Python<'p>,
        action: impl FnOnce(&Dict<'p>) -> PyResult<T>,
    ) -> PyResult<T> {
        let lock = self.lock.bind(py);
        lock.call_method0("acquire")?;
        let result = action(self.records.bind(py));
        lock.call_method0("release")?;
        result
    }

    fn persist(&self, records: &Dict<'_>) -> PyResult<()> {
        let py = records.py();
        if let Some(path) = self.path() {
            mirror::persist_records(
                records,
                &path.into_pyobject(py)?.into_any(),
                self.logger.bind(py),
            )?;
        }
        Ok(())
    }

    fn note<'p>(
        &self,
        py: Python<'p>,
        verb: &str,
        action: impl FnOnce(&Dict<'p>) -> PyResult<Dict<'p>>,
    ) -> PyResult<Dict<'p>> {
        self.locked(py, |records| {
            let result = match action(records) {
                Ok(row) => row,
                Err(e) if input_error(py, &e) => {
                    let field = match verb {
                        "create" => Some("note_id"),
                        "get" => Some("note"),
                        _ => None,
                    };
                    return notes::failure(
                        py,
                        &format!("Failed to {verb} note: {}", e.value(py)),
                        field,
                    );
                }
                Err(e) => return Err(e),
            };
            if verb != "get" && result.as_any().get_item("success")?.is_truthy()? {
                self.persist(records)?;
            }
            Ok(result)
        })
    }
}

fn input_error(py: Python<'_>, err: &PyErr) -> bool {
    err.is_instance_of::<PyValueError>(py) || err.is_instance_of::<PyTypeError>(py)
}

#[pymethods]
impl RecordMirror {
    #[new]
    fn new(py: Python<'_>, name: &str, logger: Py<PyAny>) -> PyResult<Self> {
        if !matches!(
            name,
            "notes" | "todos" | "coverage" | "threat_models" | "test_objects"
        ) {
            return Err(PyValueError::new_err("Unknown local record store"));
        }
        Ok(Self {
            name: name.into(),
            logger,
            records: PyDict::new(py).unbind(),
            lock: py.import("threading")?.call_method0("RLock")?.unbind(),
            path: Mutex::new(None),
        })
    }

    #[getter]
    fn path(&self) -> Option<PathBuf> {
        self.path.lock().unwrap().clone()
    }

    #[setter]
    fn set_path(&self, py: Python<'_>, path: Option<PathBuf>) -> PyResult<()> {
        self.locked(py, |_| {
            *self.path.lock().unwrap() = path;
            Ok(())
        })
    }

    fn hydrate(&self, py: Python<'_>, state_dir: PathBuf) -> PyResult<()> {
        self.locked(py, |records| {
            let path = state_dir.join(format!("{}.json", self.name));
            *self.path.lock().unwrap() = Some(path.clone());
            let target = path.into_pyobject(py)?.into_any();
            if self.name == "test_objects" {
                mirror::restore_inventory(records, &target, self.logger.bind(py))
            } else {
                mirror::restore_records(
                    records,
                    &target,
                    self.logger.bind(py),
                    self.name == "todos",
                )
            }
        })
    }

    #[pyo3(signature=(target,scan_targets=None))]
    fn lookup_document<'p>(
        &self,
        py: Python<'p>,
        target: Option<&str>,
        scan_targets: Option<Vec<String>>,
    ) -> PyResult<Dict<'p>> {
        let (resolved, error) = document_keys::_resolve_target(py, target, scan_targets)?;
        let Some(value) = resolved else {
            return documents::failure(py, error);
        };
        let key = document_keys::_target_identity(py, &value)?;
        let doc = self.read_document(py, &key)?;
        let result = documents::success(py, &key)?;
        result.set_item("found", doc.is_some())?;
        if let Some((content, changes)) = doc {
            result.set_item("content", content)?;
            if !changes.is_empty() {
                result.set_item("amendments", changes)?;
                result.set_item("amendments_note", documents::AMENDMENTS_NOTE)?;
            }
        } else {
            result.set_item("message", documents::NOT_FOUND)?;
        }
        Ok(result)
    }

    #[pyo3(signature=(target,content,agent_name,scan_targets=None))]
    fn save_document<'p>(
        &self,
        py: Python<'p>,
        target: Option<&str>,
        content: Option<&str>,
        agent_name: Option<&str>,
        scan_targets: Option<Vec<String>>,
    ) -> PyResult<Dict<'p>> {
        self.edit_document(py, target, content, agent_name, scan_targets, false)
    }

    #[pyo3(signature=(target,addendum,agent_name,scan_targets=None))]
    fn amend_document<'p>(
        &self,
        py: Python<'p>,
        target: Option<&str>,
        addendum: Option<&str>,
        agent_name: Option<&str>,
        scan_targets: Option<Vec<String>>,
    ) -> PyResult<Dict<'p>> {
        self.edit_document(py, target, addendum, agent_name, scan_targets, true)
    }

    fn read_document<'p>(
        &self,
        py: Python<'p>,
        identity: &str,
    ) -> PyResult<Option<(String, Bound<'p, PyList>)>> {
        self.locked(py, |rows| documents::read(rows, identity))
    }

    fn replace_document(
        &self,
        py: Python<'_>,
        identity: &str,
        body: &str,
        author: Option<&str>,
    ) -> PyResult<usize> {
        self.locked(py, |rows| {
            let count = documents::replace(rows, identity, body, author)?;
            self.persist(rows)?;
            Ok(count)
        })
    }

    fn append_amendment(
        &self,
        py: Python<'_>,
        identity: &str,
        body: &str,
        author: Option<&str>,
    ) -> PyResult<(usize, Option<String>)> {
        self.locked(py, |rows| {
            let result = documents::append(rows, identity, body, author)?;
            if result.1.is_none() {
                self.persist(rows)?;
            }
            Ok(result)
        })
    }

    fn flush(&self, py: Python<'_>) -> PyResult<()> {
        self.locked(py, |records| self.persist(records))
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(identifier,kind,source,agent_id,agent_name,details))]
    fn record_object(
        &self,
        py: Python<'_>,
        identifier: &str,
        kind: &str,
        source: &str,
        agent_id: Option<&str>,
        agent_name: Option<&str>,
        details: &Obj<'_>,
    ) -> PyResult<bool> {
        let id = inventory::strip(identifier);
        if !inventory::valid(id, source) {
            return Ok(false);
        }
        self.locked(py, |rows| {
            if !rows.contains(id)? {
                let row = inventory::entry(py, kind, source, agent_id, agent_name, details)?;
                rows.set_item(id, &row)?;
                self.persist(rows)?;
                if let Some(path) = self.path() {
                    inventory::export(&path, id, &row, self.logger.bind(py))?;
                }
            }
            Ok(true)
        })
    }

    fn matching_test_objects<'p>(&self, py: Python<'p>, text: &str) -> PyResult<Bound<'p, PyList>> {
        let items = self.locked(py, |rows| Ok(rows.items()))?;
        inventory::matches(&items, text)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(allocate,title,content,category="general",tags=None,agent_id=None,agent_name=None))]
    fn create_note<'p>(
        &self,
        allocate: &Obj<'p>,
        title: &Obj<'p>,
        content: &Obj<'p>,
        category: &str,
        tags: Option<&Obj<'p>>,
        agent_id: Option<&str>,
        agent_name: Option<&str>,
    ) -> PyResult<Dict<'p>> {
        self.note(allocate.py(), "create", |rows| {
            notes::create_note(
                rows,
                allocate,
                &title.extract::<String>()?,
                &content.extract::<String>()?,
                category,
                tags.map(|x| x.cast()).transpose()?,
                agent_id,
                agent_name,
            )
        })
    }

    #[pyo3(signature=(category=None,tags=None,search=None,include_content=false,caller_agent_id=None))]
    fn list_notes<'p>(
        &self,
        py: Python<'p>,
        category: Option<&str>,
        tags: Option<&Bound<'p, PyList>>,
        search: Option<&str>,
        include_content: bool,
        caller_agent_id: Option<&str>,
    ) -> PyResult<Dict<'p>> {
        self.locked(py, |rows| {
            let clean = py
                .import("strix.tools.nullish")?
                .getattr("clean_optional")?;
            let category = clean.call1((category,))?.extract::<Option<String>>()?;
            let search = clean.call1((search,))?.extract::<Option<String>>()?;
            views::note_listing(
                rows,
                category.as_deref(),
                tags,
                search.as_deref(),
                include_content,
                caller_agent_id,
            )
        })
    }

    #[pyo3(signature=(note_id,caller_agent_id=None))]
    fn get_note<'p>(&self, note_id: &Obj<'p>, caller_agent_id: Option<&str>) -> PyResult<Dict<'p>> {
        self.note(note_id.py(), "get", |rows| {
            notes::get_note(rows, &note_id.extract::<String>()?, caller_agent_id)
        })
    }

    #[pyo3(signature=(note_id,title=None,content=None,tags=None))]
    fn update_note<'p>(
        &self,
        note_id: &Obj<'p>,
        title: Option<&str>,
        content: Option<&str>,
        tags: Option<&Obj<'p>>,
    ) -> PyResult<Dict<'p>> {
        self.note(note_id.py(), "update", |rows| {
            notes::update_note(
                rows,
                &note_id.extract::<String>()?,
                title,
                content,
                tags.map(|v| v.cast()).transpose()?,
            )
        })
    }

    fn delete_note<'p>(&self, note_id: &Obj<'p>) -> PyResult<Dict<'p>> {
        self.note(note_id.py(), "delete", |rows| {
            notes::delete_note(rows, &note_id.extract::<String>()?)
        })
    }

    fn entries<'p>(&self, py: Python<'p>) -> PyResult<Vec<Dict<'p>>> {
        self.locked(py, ledger::coverage_entries)
    }

    fn outcome_counts<'p>(&self, py: Python<'p>) -> PyResult<Dict<'p>> {
        ledger::outcome_counts(&PyList::new(py, self.entries(py)?)?)
    }

    #[pyo3(signature=(*,outcome,surface,caller_agent_id))]
    fn list_entries<'p>(
        &self,
        py: Python<'p>,
        outcome: Option<&str>,
        surface: Option<&str>,
        caller_agent_id: Option<&str>,
    ) -> PyResult<Dict<'p>> {
        ledger::coverage_listing(
            &PyList::new(py, self.entries(py)?)?,
            outcome,
            surface,
            caller_agent_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(allocate,*,surface,risk_area,outcome,evidence,agent_id,agent_name))]
    fn record_entry<'p>(
        &self,
        allocate: &Obj<'p>,
        surface: &str,
        risk_area: &str,
        outcome: &str,
        evidence: &str,
        agent_id: Option<&str>,
        agent_name: Option<&str>,
    ) -> PyResult<Dict<'p>> {
        let py = allocate.py();
        self.locked(py, |rows| {
            let result = ledger::insert_entry(
                rows, allocate, surface, risk_area, outcome, evidence, agent_id, agent_name,
            )?;
            let row = result.as_any();
            if row.get_item("success")?.is_truthy()? {
                self.persist(rows)?;
                self.logger.bind(py).call_method1(
                    "info",
                    (
                        "Coverage recorded: id=%s outcome=%s surface=%s",
                        row.get_item("entry_id")?,
                        row.get_item("outcome")?,
                        surface.trim(),
                    ),
                )?;
            }
            Ok(result)
        })
    }

    #[pyo3(signature=(*,entry_id,outcome,evidence,agent_id,agent_name))]
    fn update_entry<'p>(
        &self,
        entry_id: &Obj<'p>,
        outcome: &str,
        evidence: &str,
        agent_id: Option<&str>,
        agent_name: Option<&str>,
    ) -> PyResult<Dict<'p>> {
        let py = entry_id.py();
        self.locked(py, |rows| {
            let result =
                ledger::revise_entry(rows, entry_id, outcome, evidence, agent_id, agent_name)?;
            let row = result.as_any();
            if row.get_item("success")?.is_truthy()? {
                self.persist(rows)?;
                let key = row.get_item("entry_id")?;
                let surface = rows
                    .as_any()
                    .get_item(&key)?
                    .call_method1("get", ("surface", ""))?;
                self.logger.bind(py).call_method1(
                    "info",
                    (
                        "Coverage updated: id=%s %s -> %s surface=%s",
                        key,
                        row.get_item("previous_outcome")?,
                        row.get_item("outcome")?,
                        surface,
                    ),
                )?;
            }
            Ok(result)
        })
    }

    #[pyo3(signature=(ctx,operation,value=None,**kwargs))]
    fn todos<'p>(
        &self,
        ctx: &Obj<'p>,
        operation: &Obj<'p>,
        value: Option<&Obj<'p>>,
        kwargs: Option<&Dict<'p>>,
    ) -> PyResult<String> {
        let py = ctx.py();
        let context = ctx.getattr("context")?;
        let agent = if let Ok(map) = context.cast::<PyDict>() {
            map.get_item("agent_id")?
        } else {
            None
        };
        let key = match agent {
            Some(id) if id.is_truthy()? => id.str()?,
            _ => PyString::new(py, "default"),
        };
        self.locked(py, |rows| {
            let tasks = rows.call_method1("setdefault", (key, PyDict::new(py)))?;
            let listing = operation.getattr("__name__")?.eq("todo_listing")?;
            let result = if listing {
                operation.call((&tasks,), kwargs)
            } else {
                operation.call((&tasks, value), kwargs)
            };
            let result = match result {
                Ok(result) => result,
                Err(e) if input_error(py, &e) => {
                    let prefix = if listing {
                        "Failed to list todos: "
                    } else if operation.getattr("__name__")?.eq("create_todos")? {
                        "Failed to create todo: "
                    } else {
                        ""
                    };
                    let error = failure_result(py, &format!("{prefix}{}", e.value(py)))?;
                    if listing {
                        error.set_item("todos", PyList::empty(py))?;
                        error.set_item("filtered_count", 0)?;
                        error.set_item("total_count", 0)?;
                        let counts = PyDict::new(py);
                        for status in todos::STATUSES {
                            counts.set_item(status, 0)?;
                        }
                        error.set_item("summary", counts)?;
                    }
                    error.into_any()
                }
                Err(e) => return Err(e),
            };
            if !listing {
                // A partially successful bulk edit still changes the snapshot.
                for key in ["success", "updated", "marked", "deleted"] {
                    if result.call_method1("get", (key,))?.is_truthy()? {
                        self.persist(rows)?;
                        break;
                    }
                }
            }
            json_text(&result)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_commits_survive_reopen_and_switching_directories_clears_rows() -> PyResult<()> {
        Python::attach(|py| {
            let tmp = tempfile::tempdir()?;
            let logger = py.import("logging")?.call_method0("getLogger")?;
            let store = RecordMirror::new(py, "notes", logger.unbind())?;
            let root = tmp.path().to_path_buf();
            store.hydrate(py, root.clone())?;
            let ids = PyList::new(py, ["id"])?;
            let allocate = ids.getattr("pop")?;
            let text = PyString::new(py, "Résumé");
            let saved = store.create_note(&allocate, &text, &text, "general", None, None, None)?;
            assert!(saved.as_any().get_item("success")?.is_truthy()?);
            let records = store.records.bind(py);
            store.hydrate(py, root.join("second"))?;
            assert!(records.is_empty());
            store.hydrate(py, root)?;
            assert!(records
                .as_any()
                .get_item("id")?
                .get_item("content")?
                .eq("Résumé")?);
            Ok(())
        })
    }

    #[test]
    fn partial_bulk_edits_are_flushed_and_errors_release_the_lock() -> PyResult<()> {
        Python::attach(|py| {
            let tmp = tempfile::tempdir()?;
            let logger = py.import("logging")?.call_method0("getLogger")?;
            let store = RecordMirror::new(py, "todos", logger.unbind())?;
            let root = tmp.path().to_path_buf();
            store.hydrate(py, root.clone())?;
            let ctx = py.import("types")?.call_method0("SimpleNamespace")?;
            ctx.setattr("context", PyDict::new(py))?;
            let rows = PyDict::new(py);
            rows.set_item("a", PyDict::new(py))?;
            rows.set_item("kept", PyDict::new(py))?;
            store.records.bind(py).set_item("default", rows)?;
            store.flush(py)?;
            let module = PyModule::new(py, "local_tasks")?;
            todos::register(&module)?;
            let options = PyDict::new(py);
            options.set_item("new_status", py.None())?;
            let ids = PyList::new(py, ["a", "missing"])?;
            let text = store.todos(
                &ctx,
                &module.getattr("change_todos")?,
                Some(&ids),
                Some(&options),
            )?;
            let result = py.import("json")?.call_method1("loads", (text,))?;
            assert!(!result.get_item("success")?.is_truthy()?);
            store.hydrate(py, root)?;
            let restored = store.records.bind(py).as_any().get_item("default")?;
            assert_eq!(restored.len()?, 1);
            assert!(restored.contains("kept")?);
            let failed: PyResult<()> = store.locked(py, |_| Err(PyValueError::new_err("example")));
            assert!(failed.is_err());
            assert!(!store.lock.bind(py).call_method0("_is_owned")?.is_truthy()?);
            Ok(())
        })
    }
}
