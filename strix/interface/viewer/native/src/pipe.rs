use super::*;

fn locked<T>(lock: &Obj<'_>, body: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    lock.call_method0("acquire")?;
    let result = body();
    lock.call_method0("release")?;
    result
}

#[pyclass(name = "_Deadline", module = "strix.interface.viewer.native")]
pub struct Deadline {
    #[pyo3(get)]
    condition: Py<PyAny>,
    #[pyo3(get)]
    deadline: Option<f64>,
    #[pyo3(get)]
    closed: bool,
}

fn now(py: Python<'_>) -> PyResult<f64> {
    py.import("time")?.call_method0("monotonic")?.extract()
}

// Use a Python daemon so interpreter shutdown owns the watchdog lifecycle.
// Never retain a mutable class borrow across a wait or a call that drops the GIL.
#[pyfunction]
fn watch(timer: &Bound<'_, Deadline>, child: &Obj<'_>) -> PyResult<()> {
    let py = timer.py();
    let condition = timer.borrow().condition.clone_ref(py).into_bound(py);
    locked(&condition, || {
        loop {
            let (closed, deadline) = {
                let t = timer.borrow();
                (t.closed, t.deadline)
            };
            if closed {
                break;
            }
            if let Some(end) = deadline {
                let remaining = end - now(py)?;
                if remaining <= 0.0 {
                    child.call_method0("kill")?;
                    break;
                }
                condition.call_method1("wait", (remaining,))?;
            } else {
                condition.call_method0("wait")?;
            }
        }
        Ok(())
    })
}

#[pymethods]
impl Deadline {
    #[new]
    fn new<'p>(py: Python<'p>, child: &Obj<'p>) -> PyResult<Py<Self>> {
        let threading = py.import("threading")?;
        let condition = threading.call_method0("Condition")?.unbind();
        let timer = Py::new(
            py,
            Self {
                condition,
                deadline: None,
                closed: false,
            },
        )?;
        let args =
            kw!(py,"target"=>wrap_pyfunction!(watch,py)?,"args"=>(&timer,child),"daemon"=>true);
        threading
            .call_method("Thread", (), Some(&args))?
            .call_method0("start")?;
        Ok(timer)
    }

    #[pyo3(signature=(seconds))]
    fn arm(slf: &Bound<'_, Self>, seconds: Option<f64>) -> PyResult<()> {
        let py = slf.py();
        let condition = slf.borrow().condition.clone_ref(py).into_bound(py);
        locked(&condition, || {
            let deadline = seconds.map(|s| now(py).map(|n| n + s)).transpose()?;
            slf.borrow_mut().deadline = deadline;
            condition.call_method0("notify")?;
            Ok(())
        })
    }

    fn close(slf: &Bound<'_, Self>) -> PyResult<()> {
        let condition = slf
            .borrow()
            .condition
            .clone_ref(slf.py())
            .into_bound(slf.py());
        locked(&condition, || {
            slf.borrow_mut().closed = true;
            condition.call_method0("notify")?;
            Ok(())
        })
    }
}

#[pyclass(
    name = "_ReportPipe",
    dict,
    module = "strix.interface.viewer.native",
    get_all
)]
pub struct ReportPipe {
    command: String,
    lock: Py<PyAny>,
    process: Option<Py<PyAny>>,
    timer: Option<Py<Deadline>>,
    binary: Option<Py<PyAny>>,
}

impl ReportPipe {
    fn start(slf: &Bound<'_, Self>, binary: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        let command = slf.borrow().command.clone();
        let env = _environment(py)?;
        if command == "run-records" {
            let git = py.import("shutil")?.call_method1("which", ("git",))?;
            if git.is_truthy()?
                && path(py)?
                    .call1((&git,))?
                    .call_method0("is_absolute")?
                    .is_truthy()?
            {
                env.set_item("STRIX_LOCAL_GIT", git)?;
            }
        }
        let sp = py.import("subprocess")?;
        let pipe = sp.getattr("PIPE")?;
        let args =
            kw!(py,"stdin"=>&pipe,"stdout"=>&pipe,"stderr"=>sp.getattr("DEVNULL")?,"env"=>env);
        let child = sp.call_method("Popen", ([text(binary)?, command],), Some(&args))?;
        slf.borrow_mut().binary = Some(binary.clone().unbind());
        slf.borrow_mut().process = Some(child.clone().unbind());
        let timer = Deadline::new(py, &child)?;
        slf.borrow_mut().timer = Some(timer);
        Ok(())
    }

    fn communicate<'p>(
        slf: &Bound<'p, Self>,
        request: &Obj<'p>,
        timeout: f64,
        asset: bool,
    ) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let child = slf.getattr("process")?;
        let input = child.getattr("stdin")?;
        let output = child.getattr("stdout")?;
        let timer = slf.getattr("timer")?;
        if input.is_none() || output.is_none() || timer.is_none() {
            return Err(PyValueError::new_err("Missing report pipes"));
        }
        timer.call_method1("arm", (timeout,))?;
        input.call_method1("write", (request,))?;
        input.call_method1("write", (PyBytes::new(py, b"\n"),))?;
        input.call_method0("flush")?;
        let line = output.call_method0("readline")?;
        let response = if asset {
            py.import("strix.interface.viewer.native")?
                .call_method1("_asset_frame", (line, output))?
        } else {
            if !line.cast::<PyBytes>()?.as_bytes().ends_with(b"\n") {
                return Err(PyValueError::new_err("Incomplete reporter response"));
            }
            line
        };
        timer.call_method1("arm", (py.None(),))?;
        Ok(response)
    }
}

#[pymethods]
impl ReportPipe {
    #[new]
    fn new(py: Python<'_>, command: String) -> PyResult<Self> {
        let lock = py.import("threading")?.call_method0("Lock")?.unbind();
        Ok(Self {
            command,
            lock,
            process: None,
            timer: None,
            binary: None,
        })
    }

    fn _stop(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let (timer, process) = {
            let mut state = slf.borrow_mut();
            (state.timer.take(), state.process.take())
        };
        if let Some(timer) = timer {
            Deadline::close(timer.bind(py))?;
        }
        if let Some(process) = process {
            let child = process.bind(py);
            child.call_method0("__enter__")?;
            let killed = child.call_method0("kill");
            child.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
            killed?;
        }
        Ok(())
    }

    fn close(slf: &Bound<'_, Self>) -> PyResult<()> {
        locked(&slf.getattr("lock")?, || Self::_stop(slf))
    }

    #[pyo3(signature=(binary,request,*,timeout=30.0,asset=false))]
    fn exchange<'p>(
        slf: &Bound<'p, Self>,
        binary: &Obj<'p>,
        request: &Obj<'p>,
        timeout: f64,
        asset: bool,
    ) -> PyResult<Obj<'p>> {
        locked(&slf.getattr("lock")?, || {
            let child = slf.getattr("process")?;
            if !child.is_none()
                && (slf.getattr("binary")?.ne(binary)? || !child.call_method0("poll")?.is_none())
            {
                Self::_stop(slf)?;
            }
            let result = (|| {
                if slf.borrow().process.is_none() {
                    Self::start(slf, binary)?;
                }
                Self::communicate(slf, request, timeout, asset)
            })();
            // Discard a lost frame, including its watchdog, before accepting another request.
            if result.is_err() {
                Self::_stop(slf)?;
            }
            result
        })
    }
}

#[test]
fn deadline_kills_only_when_armed() -> PyResult<()> {
    Python::attach(|py| {
        let event = py.import("threading")?.call_method0("Event")?;
        event.setattr("kill", event.getattr("set")?)?;
        let timer = Deadline::new(py, &event)?;
        Deadline::arm(timer.bind(py), Some(60.0))?;
        Deadline::arm(timer.bind(py), None)?;
        assert!(!event.call_method0("is_set")?.is_truthy()?);
        Deadline::arm(timer.bind(py), Some(0.0))?;
        assert!(event.call_method1("wait", (2,))?.is_truthy()?);
        Deadline::close(timer.bind(py))
    })
}
