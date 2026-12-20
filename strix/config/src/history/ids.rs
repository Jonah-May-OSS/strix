//! Pair transcript records in insertion order and retain stable SDK item identities.
use super::*;
use std::collections::{HashMap, HashSet, VecDeque};

#[pyfunction]
fn new_call_id(py: Python<'_>) -> PyResult<String> {
    let uuid = py.import("uuid")?.call_method0("uuid4")?;
    Ok(format!("call_{}", uuid.getattr("hex")?))
}

#[pyfunction]
fn _pairing_key(call_id: &Item<'_>) -> PyResult<String> {
    if call_id.is_instance_of::<PyString>() {
        call_id.extract()
    } else {
        Ok(String::new())
    }
}

#[pyfunction]
fn collect_call_ids(items: &Item<'_>) -> PyResult<HashSet<String>> {
    let mut used = HashSet::new();
    for item in items.try_iter()? {
        let item = item?;
        let id = if item.is_instance_of::<PyDict>() {
            item.call_method1("get", ("call_id",))?
        } else if is_sdk_call(&item)? {
            item.getattr("call_id")?
        } else {
            continue;
        };
        let key = _pairing_key(&id)?;
        if !key.is_empty() {
            used.insert(key);
        }
    }
    Ok(used)
}

#[pyfunction]
fn dedupe_history_call_ids<'p>(items: &Item<'p>) -> PyResult<History<'p>> {
    let mut used = HashSet::new();
    let mut pending: HashMap<String, VecDeque<String>> = HashMap::new();
    let output = PyList::empty(items.py());
    let mut changed = false;
    for item in items.try_iter()? {
        let mut item = item?;
        if item.is_instance_of::<PyDict>() {
            let kind = item.call_method1("get", ("type",))?;
            let call = kind.eq("function_call")?;
            if call || kind.eq("function_call_output")? {
                let key = _pairing_key(&item.call_method1("get", ("call_id",))?)?;
                let effective = if call {
                    let id = if key.is_empty() || used.contains(&key) {
                        new_call_id(items.py())?
                    } else {
                        key.clone()
                    };
                    used.insert(id.clone());
                    pending
                        .entry(key.clone())
                        .or_default()
                        .push_back(id.clone());
                    Some(id)
                } else {
                    pending.get_mut(&key).and_then(VecDeque::pop_front)
                };
                if let Some(id) = effective.filter(|id| id != &key) {
                    item = replace(&item, "call_id", &id)?;
                    changed = true;
                }
            }
        }
        output.append(item)?;
    }
    Ok((output, changed))
}

#[pyfunction]
pub(super) fn dedupe_input<'p>(model_input: &Item<'p>) -> PyResult<Item<'p>> {
    transform(model_input, dedupe_history_call_ids)
}

#[pyclass(module = "strix.config.tool_call_ids")]
pub(super) struct TurnCallIdRewriter {
    used: HashSet<String>,
    remap: HashMap<String, String>,
    blank: HashMap<String, String>,
    settled: HashSet<String>,
}

#[pymethods]
impl TurnCallIdRewriter {
    #[new]
    pub(super) fn new(model_input: &Item<'_>) -> PyResult<Self> {
        let used = if model_input.is_instance_of::<PyString>() {
            HashSet::new()
        } else {
            collect_call_ids(model_input)?
        };
        Ok(Self {
            used,
            remap: HashMap::new(),
            blank: HashMap::new(),
            settled: HashSet::new(),
        })
    }

    #[pyo3(signature=(item,position=None))]
    fn rewrite_item<'p>(&mut self, item: &Item<'p>, position: Option<usize>) -> PyResult<Item<'p>> {
        if !is_sdk_call(item)? {
            return Ok(item.clone());
        }
        let py = item.py();
        let original = _pairing_key(&item.getattr("call_id")?)?;
        let entry = if original.is_empty() {
            // Chat Completions uses one placeholder ID for every item.
            let fake = py
                .import("agents.models.fake_id")?
                .getattr("FAKE_RESPONSES_ID")?;
            let id = item.getattr("id")?;
            let key = if id.is_truthy()? && !id.eq(&fake)? {
                id.extract()?
            } else {
                format!(
                    "{fake}#{}",
                    position.map_or_else(|| "None".to_owned(), |n| n.to_string())
                )
            };
            self.blank.entry(key)
        } else {
            if self.settled.contains(&original) {
                return Ok(item.clone());
            }
            if self.used.insert(original.clone()) {
                self.settled.insert(original);
                return Ok(item.clone());
            }
            self.remap.entry(original)
        };
        let id = match entry {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let id = new_call_id(py)?;
                self.used.insert(id.clone());
                self.settled.insert(id.clone());
                e.insert(id)
            }
        };
        replace(item, "call_id", id)
    }

    pub(super) fn rewrite_items<'p>(&mut self, items: &Item<'p>) -> PyResult<Bound<'p, PyList>> {
        let result = PyList::empty(items.py());
        for (index, item) in items.try_iter()?.enumerate() {
            result.append(self.rewrite_item(&item?, Some(index))?)?;
        }
        Ok(result)
    }
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(new_call_id, m)?)?;
    m.add_function(wrap_pyfunction!(_pairing_key, m)?)?;
    m.add_function(wrap_pyfunction!(collect_call_ids, m)?)?;
    m.add_function(wrap_pyfunction!(dedupe_history_call_ids, m)?)?;
    m.add_function(wrap_pyfunction!(dedupe_input, m)?)?;
    m.add_class::<TurnCallIdRewriter>()
}
