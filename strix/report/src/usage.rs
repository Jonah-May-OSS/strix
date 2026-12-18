//! Host recovery journal. The worker owns accounting and checkpoint generation.
//! A reply is acknowledged only after the entire frame has been validated.
use super::*;
use pyo3::sync::MutexExt;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<LLMUsageLedger>()?;
    let update = py.import("collections")?.call_method(
        "namedtuple",
        ("UsageUpdate", ["delay"]),
        Some(&dict!(py, "module" => "strix.report.usage")),
    )?;
    m.add("UsageUpdate", update)?;
    m.add_function(wrap_pyfunction!(_configured_prices, m)?)?;
    m.add(
        "record_exchange",
        module(py, "writer")?.getattr("record_exchange")?,
    )?;
    for k in ["pricing_models", "sdk_quote", "terminal_stats"] {
        m.add(k, module(py, "pricing")?.getattr(k)?)?;
    }
    Ok(())
}

#[pyfunction]
fn _configured_prices(py: Python<'_>) -> PyResult<Obj<'_>> {
    let llm = py
        .import("strix.config.loader")?
        .call_method0("load_settings")?
        .getattr("llm")?;
    let rates = (
        llm.getattr("input_cost_per_mtok")?,
        llm.getattr("output_cost_per_mtok")?,
        llm.getattr("cached_input_cost_per_mtok")?,
    );
    Ok((llm.getattr("model")?, rates).into_pyobject(py)?.into_any())
}

fn models<'p>(py: Python<'p>, model: &str) -> PyResult<Obj<'p>> {
    module(py, "usage")?.call_method(
        "pricing_models",
        (model,),
        Some(&dict!(py, "ledger" => true)),
    )
}
fn quote(py: Python<'_>, row: &Obj<'_>, candidates: &Obj<'_>) -> PyResult<Option<f64>> {
    module(py, "usage")?
        .call_method1("sdk_quote", (row, candidates))?
        .extract()
}
fn send(py: Python<'_>, request: &[u8]) -> PyResult<Vec<u8>> {
    module(py, "usage")?
        .call_method1("record_exchange", (PyBytes::new(py, request),))?
        .extract()
}

fn invalid() -> PyErr {
    PyOSError::new_err("Invalid usage ledger response")
}
fn split(data: &[u8]) -> PyResult<(&[u8], &[u8])> {
    let pos = data.iter().position(|&c| c == b'\t').ok_or_else(invalid)?;
    Ok((&data[..pos], &data[pos + 1..]))
}
fn record_cost(record: &Obj<'_>) -> PyResult<f64> {
    if !field(record, "agents")?.is_instance_of::<PyList>() {
        return Err(invalid());
    }
    let cost = field(record, "cost")?;
    if !(cost.is_exact_instance_of::<pyo3::types::PyFloat>()
        || cost.is_exact_instance_of::<pyo3::types::PyInt>())
    {
        return Err(invalid());
    }
    cost.extract::<f64>()
        .ok()
        .filter(|x| x.is_finite())
        .ok_or_else(invalid)
}
#[derive(Default)]
struct Journal {
    id: String,
    entries: Vec<Vec<u8>>,
    offset: usize,
    cached: Option<(Value, f64)>,
    plans: VecDeque<(Vec<u8>, Vec<u8>)>,
}
impl Journal {
    fn apply<'p>(
        &mut self,
        py: Python<'p>,
        frame: &[u8],
        mode: &str,
        publishing: bool,
        key: Value,
    ) -> PyResult<Obj<'p>> {
        let mut body = frame;
        let mut compact = None;
        if let Some(rest) = frame.strip_prefix(b"compact\t") {
            let (id, rest) = split(rest)?;
            let (event, rest) = split(rest)?;
            let hash = Sha256::new()
                .chain_update(self.id.as_bytes())
                .chain_update(event)
                .finalize();
            let expected = format!("{hash:x}");
            if id != expected.as_bytes() {
                return Err(PyOSError::new_err("Invalid usage checkpoint digest"));
            }
            compact = Some((expected, event));
            body = rest;
        }
        let mut receipt = None;
        if publishing {
            let (record, warnings) = split(body)?;
            body = record;
            let value = loads(py, warnings).map_err(|_| invalid())?;
            if field(&value, "warnings")?.extract::<Vec<String>>().is_err() {
                return Err(PyOSError::new_err("Invalid publication warnings"));
            }
            receipt = Some(value);
        }
        let value = loads(py, body).map_err(|_| invalid())?;
        let amount = match mode {
            "delta" => {
                if !field(&value, "usage")?.is_instance_of::<PyDict>()
                    || !field(&value, "providers")?.is_instance_of::<PyDict>()
                {
                    return Err(invalid());
                }
                None
            }
            "record" => Some(record_cost(&value)?),
            _ => Some(
                value
                    .extract::<f64>()
                    .ok()
                    .filter(|x| x.is_finite())
                    .ok_or_else(invalid)?,
            ),
        };
        if let Some((id, event)) = compact {
            self.id = id;
            self.entries = vec![event.to_vec()];
            self.cached = None;
        }
        if let Some(cost) = amount {
            self.cached = Some((key, cost));
        }
        self.offset = self.entries.len();
        match receipt {
            Some(r) => Ok((value, r).into_pyobject(py)?.into_any()),
            None => Ok(value),
        }
    }
}
#[pyclass(module = "strix.report.usage", frozen)]
struct LLMUsageLedger {
    started: u64,
    subscription: std::sync::atomic::AtomicBool,
    journal: Mutex<Journal>,
}
impl LLMUsageLedger {
    fn lock(&self, py: Python<'_>) -> PyResult<MutexGuard<'_, Journal>> {
        self.journal
            .lock_py_attached(py)
            .map_err(|_| PyRuntimeError::new_err("Ledger lock poisoned"))
    }
    fn key(&self, py: Python<'_>) -> PyResult<Value> {
        let rates = module(py, "usage")?.call_method0("_configured_prices")?;
        let prices = decode(&encode(&rates)?)?;
        Ok(json!({"model":prices[0],"rates":prices[1],"subscription":self.zero_cost()}))
    }
    fn query<'p>(
        &self,
        py: Python<'p>,
        mode: &str,
        publication: Option<&[u8]>,
    ) -> PyResult<Obj<'p>> {
        let key = self.key(py)?;
        let mut journal = self.lock(py)?;
        if mode == "cost" {
            if let Some((old, value)) = &journal.cached {
                if old == &key {
                    return Ok(value.into_pyobject(py)?.into_any());
                }
            }
        }
        let mut offset = journal.offset;
        let mut header = key.clone();
        header["mode"] = json!(mode);
        header["id"] = json!(journal.id);
        if mode == "delta" {
            header["clock_ns"] = json!([self.started, now(py)?]);
        }
        loop {
            header["offset"] = json!(offset);
            let mut bytes = publication.unwrap_or(b"ledger").to_vec();
            bytes.push(b'\t');
            bytes.extend(header.to_string().bytes());
            bytes.push(b'\t');
            for (index, event) in journal.entries[offset..].iter().enumerate() {
                if index > 0 {
                    bytes.push(b'\t');
                }
                bytes.extend(event);
            }
            let reply = send(py, &bytes)?;
            if reply != b"replay" {
                return journal.apply(py, &reply, mode, publication.is_some(), key);
            }
            if offset == 0 {
                return Err(PyOSError::new_err("Usage journal recovery failed"));
            }
            offset = 0;
        }
    }
    fn append(&self, py: Python<'_>, event: Vec<u8>) -> PyResult<()> {
        let flush = {
            let mut journal = self.lock(py)?;
            journal.entries.push(event);
            journal.cached = None;
            journal.entries.len() - journal.offset >= 128
        };
        if flush {
            self.query(py, "cost", None)?;
        }
        Ok(())
    }
    fn prepare(&self, py: Python<'_>, request: Vec<u8>, cache: bool) -> PyResult<Vec<u8>> {
        if cache {
            let mut journal = self.lock(py)?;
            if let Some(index) = journal.plans.iter().position(|(k, _)| k == &request) {
                let entry = journal.plans.remove(index).ok_or_else(invalid)?;
                let result = entry.1.clone();
                journal.plans.push_front(entry);
                return Ok(result);
            }
        }
        let frame = [b"prepare-usage\t".as_slice(), &request].concat();
        let result = pricing::stats(py, "usage", &frame, true)?;
        if cache && plan(&result).is_ok() {
            let mut journal = self.lock(py)?;
            journal.plans.push_front((request, result.clone()));
            journal.plans.truncate(32);
        }
        Ok(result)
    }

    fn import<'p>(&self, py: Python<'p>, source: &Obj<'p>, file: bool) -> PyResult<Obj<'p>> {
        let key = self.key(py)?;
        let mut header = key.clone();
        let id = uuid(py)?;
        header["mode"] = json!("import");
        header["id"] = json!(id);
        header["offset"] = json!(0);
        let payload = encode(source)?;
        // SDK pricing callbacks may read the same ledger. Never hold its lock
        // across the callback or overwrite charges that arrived during import.
        let revision = {
            let journal = self.lock(py)?;
            (journal.id.clone(), journal.entries.len())
        };
        let ask = |header: &Value, proof: &[u8]| {
            let encoded = header.to_string();
            let frame = if file {
                [
                    b"restore\t".as_slice(),
                    &payload,
                    b"\t",
                    encoded.as_bytes(),
                    proof,
                ]
                .concat()
            } else {
                [b"ledger\t".as_slice(), encoded.as_bytes(), b"\t", &payload].concat()
            };
            send(py, &frame)
        };
        let mut reply = ask(&header, b"")?;
        if reply == b"null" {
            return Err(PyTypeError::new_err(format!(
                "run.json at {source} is not an object"
            )));
        }
        if let Some(data) = reply.strip_prefix(b"price\t") {
            let cut = data.iter().position(|&c| c == b'\t').unwrap_or(data.len());
            let mut quotes = vec![];
            for pair in loads(py, &data[..cut])?.try_iter()? {
                let pair = pair?;
                let candidates = models(py, &pair.get_item(0)?.extract::<String>()?)?;
                let mut amount = None;
                if candidates.is_truthy()? {
                    for row in pair.get_item(1)?.try_iter()? {
                        amount = quote(py, &row?, &candidates)?;
                        if amount.is_some() {
                            break;
                        }
                    }
                }
                quotes.push(amount);
            }
            header["quotes"] = json!(quotes);
            reply = ask(&header, &data[cut..])?;
        }
        if file {
            if let Some(frame) = reply.strip_prefix(b"empty\t") {
                let result = loads(py, frame).map_err(|_| invalid())?;
                check_restore(&result, true)?;
                return Ok(result);
            }
        }
        let (event, data) = split(reply.strip_prefix(b"ready\t").ok_or_else(invalid)?)?;
        if !event.starts_with(br#"{"kind":"checkpoint","#) || !event.ends_with(b"}") {
            return Err(invalid());
        }
        let result = if !file && data == b"same" {
            source.clone()
        } else {
            loads(py, data).map_err(|_| invalid())?
        };
        let cost = if file {
            check_restore(&result, false)?;
            record_cost(&field(&field(&result, "record")?, "llm_usage")?)?
        } else {
            record_cost(&result)?
        };
        let mut journal = self.lock(py)?;
        if journal.id != revision.0 || journal.entries.len() != revision.1 {
            return Err(PyRuntimeError::new_err(
                "Usage changed during report restore",
            ));
        }
        journal.id = id;
        journal.entries = vec![event.to_vec()];
        journal.offset = 1;
        journal.cached = Some((key, cost));
        Ok(result)
    }
}
fn check_restore(result: &Obj<'_>, empty: bool) -> PyResult<()> {
    if !field(result, "record")?.is_instance_of::<PyDict>() {
        return Err(invalid());
    }
    for (k, v) in result.cast::<PyDict>().map_err(|_| invalid())?.iter() {
        let ok = match string(&k).as_str() {
            "record" => !empty || !v.is_truthy()?,
            "findings" => v
                .cast::<PyList>()
                .is_ok_and(|l| l.iter().all(|r| r.is_instance_of::<PyDict>())),
            "start_time" | "end_time" | "markdown" => {
                !empty && v.is_instance_of::<pyo3::types::PyString>()
            }
            _ => false,
        };
        if !ok {
            return Err(invalid());
        }
    }
    Ok(())
}
type Plan<'a> = (Option<f64>, Vec<Value>, &'a [u8]);
fn plan(reply: &[u8]) -> PyResult<Option<Plan<'_>>> {
    let raw = reply.strip_suffix(b"\n").unwrap_or(reply);
    if raw == b"null" {
        return Ok(None);
    }
    let (head, receipt) = split(raw)?;
    let (delay, rows): (Option<f64>, Vec<Value>) =
        serde_json::from_slice(head).map_err(|_| invalid())?;
    if delay.is_some_and(|x| !x.is_finite() || x < 0.0)
        || rows.iter().any(|v| !v.is_object())
        || !receipt.starts_with(br#"[{"requests":"#)
        || !receipt.ends_with(b"]")
        || receipt.contains(&b'\t')
    {
        return Err(invalid());
    }
    Ok(Some((delay, rows, receipt)))
}
#[pymethods]
impl LLMUsageLedger {
    #[new]
    fn new(py: Python<'_>) -> PyResult<Self> {
        Ok(Self {
            started: now(py)?,
            subscription: false.into(),
            journal: Mutex::new(Journal {
                id: uuid(py)?,
                ..Journal::default()
            }),
        })
    }
    #[getter]
    fn zero_cost(&self) -> bool {
        self.subscription.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[setter]
    fn set_zero_cost(&self, value: bool) {
        self.subscription
            .store(value, std::sync::atomic::Ordering::Relaxed)
    }
    #[getter]
    fn _journal<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyList>> {
        PyList::new(
            py,
            self.lock(py)?.entries.iter().map(|v| PyBytes::new(py, v)),
        )
    }
    #[getter]
    fn _offset(&self, py: Python<'_>) -> PyResult<usize> {
        Ok(self.lock(py)?.offset)
    }
    #[getter]
    fn _id(&self, py: Python<'_>) -> PyResult<String> {
        Ok(self.lock(py)?.id.clone())
    }
    #[getter]
    fn total_cost(&self, py: Python<'_>) -> PyResult<f64> {
        self.query(py, "cost", None)?.extract()
    }
    fn to_record<'p>(&self, py: Python<'p>) -> PyResult<Obj<'p>> {
        self.query(py, "record", None)
    }
    fn process_totals<'p>(&self, py: Python<'p>) -> PyResult<Obj<'p>> {
        self.query(py, "delta", None)
    }
    fn publish<'p>(&self, py: Python<'p>, request: &[u8]) -> PyResult<Obj<'p>> {
        self.query(py, "record", Some(request))
    }
    fn hydrate<'p>(&self, py: Python<'p>, raw_usage: &Obj<'p>) -> PyResult<Obj<'p>> {
        if raw_usage.is_instance_of::<PyDict>() {
            self.import(py, raw_usage, false)
        } else {
            self.import(py, &PyDict::new(py), false)
        }
    }
    fn restore_report<'p>(&self, py: Python<'p>, run_dir: &Obj<'p>) -> PyResult<Obj<'p>> {
        let path = writer::path(run_dir)?;
        self.import(py, &path.str()?.into_any(), true).map_err(|e| {
            if e.is_instance_of::<PyOSError>(py) {
                PyRuntimeError::new_err(format!("Cannot restore report at {path}: {e}"))
            } else {
                e
            }
        })
    }
    fn record_observed_cost(&self, py: Python<'_>, cost: f64) -> PyResult<()> {
        if !self.zero_cost() && cost > 0.0 {
            if !cost.is_finite() {
                return Err(PyValueError::new_err("Invalid observed cost"));
            }
            self.append(
                py,
                json!({"kind":"observed","cost":cost})
                    .to_string()
                    .into_bytes(),
            )?;
        }
        Ok(())
    }
    fn record_provider(&self, py: Python<'_>, event: Vec<u8>) -> PyResult<()> {
        self.append(py, event)
    }
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(*,agent_id,usage,agent_name=None,model=None,publication=None,now_ns=None))]
    fn record<'p>(
        &self,
        py: Python<'p>,
        agent_id: &str,
        usage: &Obj<'p>,
        agent_name: Option<&str>,
        model: Option<&str>,
        publication: Option<(u64, u64)>,
        now_ns: Option<u64>,
    ) -> PyResult<Option<Obj<'p>>> {
        if usage.is_none() {
            return Ok(None);
        }
        let counters = py
            .import("agents.usage")?
            .call_method1("serialize_usage", (usage,))?;
        let candidates = match model.filter(|m| !m.is_empty() && !self.zero_cost()) {
            Some(name) => models(py, name)?,
            None => PyTuple::empty(py).into_any(),
        };
        let priced = candidates.is_truthy()?;
        let source = dict!(py, "id" => agent_id, "name" => agent_name, "model" => model, "usage" => counters);
        let req = source.copy()?;
        req.set_item("priced", priced)?;
        req.set_item("now_ns", now_ns)?;
        req.set_item("publication", publication)?;
        let bytes = encode(&req)?;
        let cache = !priced && now_ns.is_none() && bytes.len() <= 4096;
        let reply = self.prepare(py, bytes, cache);
        let prepared = reply
            .as_ref()
            .map_err(|e| e.clone_ref(py))
            .and_then(|b| plan(b));
        let (delay, rows, receipt) = match prepared {
            Ok(Some(data)) => data,
            Ok(None) => return Ok(None),
            Err(e)
                if !priced
                    && (e.is_instance_of::<PyOSError>(py)
                        || e.is_instance_of::<PyValueError>(py)) =>
            {
                log(py, "warning", "Usage publication deferred");
                source.set_item("kind", "add")?;
                source.set_item("estimate", PyList::empty(py))?;
                self.append(py, encode(&source)?)?;
                return Ok(Some(
                    module(py, "usage")?.call_method1("UsageUpdate", (py.None(),))?,
                ));
            }
            Err(e) => return Err(e),
        };
        let mut quotes = Vec::new();
        if priced {
            for row in rows {
                if let Some(value) =
                    quote(py, &loads(py, row.to_string().as_bytes())?, &candidates)?
                {
                    quotes.push(value);
                }
            }
        }
        self.append(
            py,
            [
                b"[".as_slice(),
                receipt,
                b",",
                json!(quotes).to_string().as_bytes(),
                b"]",
            ]
            .concat(),
        )?;
        Ok(Some(
            module(py, "usage")?.call_method1("UsageUpdate", (delay,))?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_plans_are_rejected_before_quoting() {
        for bytes in [
            b"[]".as_slice(),
            b"[-1,[]]\t{}",
            b"[0,[]]\t{}",
            b"[null,[0]]\t{}",
            b"[null,[]]\t[{\"requests\":1}]\t{}",
        ] {
            assert!(plan(bytes).is_err());
        }
        assert!(plan(b"null\n").unwrap().is_none());
        let valid = plan(b"[0,[]]\t[{\"requests\":1}]\n").unwrap().unwrap();
        assert_eq!(valid.0, Some(0.0));
    }
    #[test]
    fn acknowledge_only_a_complete_authenticated_checkpoint() {
        Python::attach(|py| {
            let mut ledger = Journal {
                id: "original".into(),
                entries: vec![vec![1], vec![2]],
                offset: 1,
                ..Journal::default()
            };
            let checkpoint = br#"{"kind":"checkpoint","baseline":2}"#;
            let digest = Sha256::new()
                .chain_update(b"original")
                .chain_update(checkpoint)
                .finalize();
            let id = format!("{digest:x}");
            let prefix = format!(
                "compact\t{id}\t{}\t",
                std::str::from_utf8(checkpoint).unwrap()
            );
            let complete = "{\"cost\":1.5,\"agents\":[]}\t{\"warnings\":[]}";
            for invalid in [
                prefix.clone() + r#"{"cost":1.5,"agents":[]}"#,
                prefix.clone() + "{\"cost\":9}\t{\"warnings\":[]}",
                prefix.clone() + "{\"cost\":1e999,\"agents\":[]}\t{\"warnings\":[]}",
                prefix.clone() + "{\"cost\":1.5,\"agents\":[]}\t{\"warnings\":[null]}",
                prefix.replace("baseline", "wrong") + complete,
            ] {
                assert!(ledger
                    .apply(py, invalid.as_bytes(), "record", true, Value::Null)
                    .is_err());
                assert_eq!(ledger.id, "original");
                assert_eq!(ledger.offset, 1);
                assert_eq!(ledger.entries.len(), 2);
                assert!(ledger.cached.is_none());
            }
            ledger
                .apply(
                    py,
                    (prefix + complete).as_bytes(),
                    "record",
                    true,
                    Value::Null,
                )
                .unwrap();
            assert_eq!(ledger.id, id);
            assert_eq!(ledger.offset, 1);
            assert_eq!(ledger.entries, [checkpoint.to_vec()]);
            assert_eq!(ledger.cached, Some((Value::Null, 1.5)));
        })
    }
}
