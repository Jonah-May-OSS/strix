use super::*;
use protocol::{FRAME_LIMIT, VERSION};
use std::collections::VecDeque;

const EVENTS: usize = 5000;
const BATCH: usize = 512 * 1024;
type List<'p> = Bound<'p, PyList>;
type Bytes<'p> = Bound<'p, PyBytes>;

fn encode<'p>(m: &Module<'p>, value: &Obj<'p>) -> PyResult<Bytes<'p>> {
    Ok(m.getattr("_encoder")?
        .call_method1("encode", (value,))?
        .call_method0("encode")?
        .cast_into()?)
}

fn exchange<'p>(m: &Module<'p>, operation: &str, payload: &[u8]) -> PyResult<Bytes<'p>> {
    let py = m.py();
    let binary = m.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Err(PyFileNotFoundError::new_err(
            "Install strix-report or configure STRIX_REPORT_BIN",
        ));
    }
    let input = PyBytes::new_with(py, operation.len() + 1 + payload.len(), |buf| {
        buf[..operation.len()].copy_from_slice(operation.as_bytes());
        buf[operation.len()] = b'\t';
        buf[operation.len() + 1..].copy_from_slice(payload);
        Ok(())
    })?;
    Ok(m.getattr("_pipe")?
        .call_method1("exchange", (binary, input))?
        .cast_into()?)
}
fn line<'a>(reply: &'a Bytes<'_>) -> &'a [u8] {
    let raw = reply.as_bytes();
    raw.strip_suffix(b"\n").unwrap_or(raw)
}
fn pair(data: &[u8]) -> PyResult<(&[u8], &[u8])> {
    let pos = data
        .iter()
        .position(|b| *b == b'\t')
        .ok_or_else(|| PyValueError::new_err("Incomplete terminal projection"))?;
    Ok((&data[..pos], &data[pos + 1..]))
}
fn loads<'p>(py: Python<'p>, data: &[u8]) -> PyResult<Obj<'p>> {
    py.import("json")?
        .call_method1("loads", (PyBytes::new(py, data),))
}

#[pyfunction(pass_module)]
pub(super) fn wire_bytes<'p>(m: &Module<'p>, message: &Obj<'p>) -> PyResult<Bytes<'p>> {
    let reply = exchange(m, "wire", encode(m, message)?.as_bytes())?;
    Ok(PyBytes::new(m.py(), line(&reply)))
}
#[pyfunction(pass_module)]
pub(super) fn project<'p>(m: &Module<'p>, operation: &str, value: &Obj<'p>) -> PyResult<Obj<'p>> {
    let reply = exchange(m, operation, encode(m, value)?.as_bytes())?;
    loads(m.py(), line(&reply))
}

struct Cached {
    payload: Py<PyBytes>,
    revision: u64,
    digest: Py<PyBytes>,
    frame: Py<PyBytes>,
}

#[pyclass(module = "strix.interface.tui.backend.projection")]
struct StateProjection {
    last: Option<Cached>,
}
#[pymethods]
impl StateProjection {
    #[new]
    fn new() -> Self {
        Self { last: None }
    }
    #[pyo3(signature=(state,revision,previous))]
    fn frame<'p>(
        &mut self,
        py: Python<'p>,
        state: &Obj<'p>,
        revision: u64,
        previous: Option<&Bytes<'p>>,
    ) -> PyResult<(Bytes<'p>, Bytes<'p>)> {
        let m = py.import("strix.interface.tui.backend.projection")?;
        let payload = encode(&m, state)?;
        if let Some(last) = self
            .last
            .as_ref()
            .filter(|c| c.payload.bind(py).as_bytes() == payload.as_bytes())
        {
            let digest = last.digest.bind(py);
            if previous.is_some_and(|v| v.as_bytes() == digest.as_bytes()) {
                return Ok((digest.clone(), PyBytes::new(py, b"")));
            }
            if last.revision == revision {
                return Ok((digest.clone(), last.frame.bind(py).clone()));
            }
        }
        let input = [
            format!("[{VERSION},{revision},").as_bytes(),
            payload.as_bytes(),
            b"]",
        ]
        .concat();
        let response = exchange(&m, "state-frame", &input)?;
        let (body, hash) = pair(line(&response))?;
        let digest = PyBytes::new(py, hash);
        let frame = PyBytes::new(py, body);
        self.last = if payload.as_bytes().len() <= 48 * 1024
            && !state.get_item("pending_approvals")?.is_truthy()?
        {
            Some(Cached {
                payload: payload.unbind(),
                revision,
                digest: digest.clone().unbind(),
                frame: frame.clone().unbind(),
            })
        } else {
            None
        };
        Ok((digest, frame))
    }
}

// Keep only a single encoded batch plus the first row of the next batch.
struct Batches {
    items: Py<PyList>,
    start: usize,
    pending: Option<Py<PyBytes>>,
    done: bool,
}
impl Batches {
    fn new(items: &List<'_>) -> Self {
        Self {
            items: items.clone().unbind(),
            start: 0,
            pending: None,
            done: false,
        }
    }
    fn next(&mut self, m: &Module<'_>, target: usize) -> PyResult<Option<(usize, Vec<u8>)>> {
        if self.done {
            return Ok(None);
        }
        let start = self.start;
        let mut batch = vec![b'['];
        let items = self.items.bind(m.py());
        while self.start < items.len() {
            let row = match self.pending.take() {
                Some(v) => v.into_bound(m.py()),
                None => encode(m, &items.get_item(self.start)?)?,
            };
            if batch.len() > 1 {
                if batch.len() + row.as_bytes().len() > target {
                    self.pending = Some(row.unbind());
                    break;
                }
                batch.push(b',');
            }
            batch.extend_from_slice(row.as_bytes());
            self.start += 1;
        }
        self.done = self.start == items.len();
        batch.push(b']');
        Ok(Some((start, batch)))
    }
}

#[pyfunction(pass_module)]
pub(super) fn project_items<'p>(m: &Module<'p>, items: &List<'p>) -> PyResult<List<'p>> {
    let out = PyList::empty(m.py());
    if !items.is_empty() {
        let mut batches = Batches::new(items);
        while let Some((_, batch)) = batches.next(m, BATCH)? {
            let reply = exchange(m, "items", &batch)?;
            out.call_method1("extend", (loads(m.py(), line(&reply))?,))?;
        }
    }
    Ok(out)
}

#[pyfunction(pass_module)]
pub(super) fn single_event<'p>(
    m: &Module<'p>,
    previous: &Bytes<'p>,
    row: &Obj<'p>,
    revision: u64,
) -> PyResult<(Bytes<'p>, List<'p>)> {
    let py = m.py();
    let tail = format!(",{EVENTS},{VERSION},{revision}]");
    let input = [
        b"[".as_slice(),
        previous.as_bytes(),
        b",",
        encode(m, row)?.as_bytes(),
        tail.as_bytes(),
    ]
    .concat();
    let reply = exchange(m, "single-event", &input)?;
    let mut parts = line(&reply).split(|b| *b == b'\t');
    let index = PyBytes::new(py, parts.next().unwrap_or_default());
    let frames = PyList::empty(py);
    for part in parts {
        frames.append(PyBytes::new(py, part))?;
    }
    Ok((index, frames))
}

#[pyfunction(pass_module)]
pub(super) fn project_snapshot<'p>(
    m: &Module<'p>,
    name: &str,
    source: &List<'p>,
) -> PyResult<(List<'p>, List<'p>)> {
    let py = m.py();
    let rows = PyList::empty(py);
    let indices = PyList::empty(py);
    if !source.is_empty() {
        let mut batches = Batches::new(source);
        let key = encode(m, &PyString::new(py, name))?;
        while let Some((offset, batch)) = batches.next(m, BATCH)? {
            let input = [
                b"[".as_slice(),
                key.as_bytes(),
                format!(",{offset},").as_bytes(),
                &batch,
                b"]",
            ]
            .concat();
            let reply = exchange(m, "snapshot-batch", &input)?;
            let (body, index) = pair(line(&reply))?;
            rows.call_method1("extend", (loads(py, body)?,))?;
            indices.append(PyBytes::new(py, index))?;
        }
    }
    Ok((rows, indices))
}

#[pyfunction(pass_module,signature=(name,rows,previous))]
pub(super) fn collection_diff<'p>(
    m: &Module<'p>,
    name: &str,
    rows: &List<'p>,
    previous: Option<&Bytes<'p>>,
) -> PyResult<(Bytes<'p>, bool, List<'p>)> {
    let py = m.py();
    let token = previous.map_or(b"null".as_slice(), |v| v.as_bytes());
    let (source, reply) = if name == "events" {
        let ids = PyList::empty(py);
        for row in rows.iter() {
            ids.append(get(&row, "id")?)?;
        }
        let input = [
            b"[".as_slice(),
            token,
            b",",
            encode(m, &ids)?.as_bytes(),
            format!(",{EVENTS}]").as_bytes(),
        ]
        .concat();
        (rows.clone(), exchange(m, "event-diff", &input)?)
    } else {
        let (source, indices) = project_snapshot(m, name, rows)?;
        let joined = PyBytes::new(py, b",").call_method1("join", (indices,))?;
        let input = [
            b"[".as_slice(),
            token,
            b",[",
            joined.cast::<PyBytes>()?.as_bytes(),
            b"]]",
        ]
        .concat();
        (source, exchange(m, "snapshot-diff", &input)?)
    };
    let (index, body) = pair(line(&reply))?;
    let plan = loads(py, body)?;
    let bootstrap = plan.get_item(0)?.is_truthy()?;
    let changes = plan.get_item(1)?.cast_into::<PyList>()?;
    let out = PyList::empty(py);
    for change in changes.iter() {
        if bootstrap || change.get_item("op")?.eq("upsert")? {
            let row = source.get_item(change.get_item("item")?.extract()?)?;
            if bootstrap {
                out.append(row)?;
            } else {
                change.set_item("item", row)?;
            }
        }
    }
    Ok((
        PyBytes::new(py, index),
        bootstrap,
        if bootstrap { out } else { changes },
    ))
}

#[pyclass(module = "strix.interface.tui.backend.projection")]
pub(super) struct Frames {
    module: Py<PyModule>,
    name: String,
    revision: u64,
    base: Option<u64>,
    batches: Batches,
    pending: VecDeque<Py<PyBytes>>,
}
#[pymethods]
impl Frames {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<Py<PyBytes>>> {
        if let Some(frame) = self.pending.pop_front() {
            return Ok(Some(frame));
        }
        let m = self.module.bind(py);
        let Some((offset, batch)) = self.batches.next(m, FRAME_LIMIT)? else {
            return Ok(None);
        };
        let header = kw!(py,"version"=>VERSION,"collection"=>&self.name,"revision"=>self.revision,"base_revision"=>self.base,"offset"=>offset,"total"=>self.batches.items.bind(py).len());
        let encoded = encode(m, &header)?;
        let prefix = encoded.as_bytes();
        let input = [&prefix[..prefix.len() - 1], b",\"rows\":", &batch, b"}"].concat();
        let response = exchange(m, "frames", &input)?;
        for part in line(&response).split(|b| *b == b'\t') {
            self.pending.push_back(PyBytes::new(py, part).unbind());
        }
        Ok(self.pending.pop_front())
    }
}
#[pyfunction(pass_module,signature=(name,revision,values,base_revision))]
pub(super) fn collection_frames(
    m: &Module<'_>,
    name: String,
    revision: u64,
    values: &List<'_>,
    base_revision: Option<u64>,
) -> Frames {
    Frames {
        module: m.clone().unbind(),
        name,
        revision,
        base: base_revision,
        batches: Batches::new(values),
        pending: VecDeque::new(),
    }
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("PROTOCOL_VERSION", VERSION)?;
    m.add("SCAN_MODES", ("quick", "standard", "deep"))?;
    m.add("SCOPE_MODES", ("auto", "diff", "full"))?;
    m.add("MAX_TERMINAL_EVENTS", EVENTS)?;
    m.add("MAX_TERMINAL_VULNERABILITIES", 1000)?;
    let native = native(py)?;
    m.add("executable", native.getattr("executable")?)?;
    let pipe = native.call_method1("_ReportPipe", ("terminal-projection",))?;
    py.import("atexit")?
        .call_method1("register", (pipe.getattr("close")?,))?;
    m.add("_pipe", pipe)?;
    let options =
        kw!(py,"default"=>py.get_type::<PyString>(),"ensure_ascii"=>false,"separators"=>(",",":"));
    m.add(
        "_encoder",
        py.import("json")?
            .call_method("JSONEncoder", (), Some(&options))?,
    )?;
    m.add_class::<StateProjection>()?;
    export!(
        m,
        wire_bytes,
        project,
        project_items,
        project_snapshot,
        single_event,
        collection_diff,
        collection_frames
    )
}

#[test]
fn batches_keep_offsets_and_empty_bootstrap() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "projection")?;
        register(&m)?;
        let items = PyList::empty(py);
        let mut empty = Batches::new(&items);
        assert_eq!(empty.next(&m, 5)?, Some((0, b"[]".to_vec())));
        assert!(empty.next(&m, 5)?.is_none());
        for n in [0, 1, 20, 30000] {
            items.append(n)?;
        }
        let mut parts = Batches::new(&items);
        assert_eq!(parts.next(&m, 5)?, Some((0, b"[0,1]".to_vec())));
        assert_eq!(parts.next(&m, 5)?, Some((2, b"[20]".to_vec())));
        assert_eq!(parts.next(&m, 5)?, Some((3, b"[30000]".to_vec())));
        assert!(parts.next(&m, 5)?.is_none());
        Ok(())
    })
}
