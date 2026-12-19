use super::*;

// Slots live only for the duration of one projection. The worker can select
// values by position and encoded size without receiving their contents.
struct Slots<'p> {
    width: usize,
    depth: usize,
    items: usize,
    remaining: usize,
    private: Vec<String>,
    values: Bound<'p, PyList>,
    date: Obj<'p>,
    model: Obj<'p>,
    mapping: Obj<'p>,
    sequence: Bound<'p, PyTuple>,
    dataclasses: Bound<'p, PyModule>,
    dumps: Obj<'p>,
    options: Dict<'p>,
}

impl<'p> Slots<'p> {
    fn new(py: Python<'p>) -> PyResult<Self> {
        let limits = log_module(py)?.call_method0("_detail_policy")?;
        let abc = py.import("collections.abc")?;
        let builtins = py.import("builtins")?;
        Ok(Self {
            width: limits.get_item("chars")?.extract()?,
            depth: limits.get_item("depth")?.extract()?,
            items: limits.get_item("items")?.extract()?,
            remaining: limits.get_item("nodes")?.extract()?,
            private: limits.get_item("private")?.extract()?,
            values: PyList::empty(py),
            date: py.import("datetime")?.getattr("date")?,
            model: py.import("pydantic")?.getattr("BaseModel")?,
            mapping: abc.getattr("Mapping")?,
            sequence: PyTuple::new(
                py,
                [
                    abc.getattr("Sequence")?,
                    builtins.getattr("set")?,
                    builtins.getattr("frozenset")?,
                ],
            )?,
            dataclasses: py.import("dataclasses")?,
            dumps: py.import("json")?.getattr("dumps")?,
            options: fields!(py,"ensure_ascii"=>false,"allow_nan"=>false),
        })
    }
    fn slot(&self, value: &Obj<'p>) -> PyResult<(usize, usize)> {
        let size = self
            .dumps
            .call((value,), Some(&self.options))?
            .call_method0("encode")?
            .len()?;
        let index = self.values.len();
        self.values.append(value)?;
        Ok((index, size))
    }
    fn scalar(&self, value: &Obj<'p>) -> PyResult<Obj<'p>> {
        Ok(fields!(value.py(),"scalar"=>self.slot(value)?).into_any())
    }
    fn shape(&mut self, value: &Obj<'p>, depth: usize) -> PyResult<Obj<'p>> {
        let py = value.py();
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| PyValueError::new_err("diagnostic tree too large"))?;
        if value.is_none() {
            return Ok(PyString::new(py, "null").into_any());
        }
        if numeric(value) {
            return self.scalar(value);
        }
        if value.is_instance_of::<PyString>() {
            return self.scalar(&cut(value, self.width)?);
        }
        if value.is_instance(&self.date)? {
            return self.scalar(&value.call_method0("isoformat")?);
        }
        if depth >= self.depth {
            return self.scalar(&PyString::new(py, "…"));
        }
        let value = if value.is_instance(&self.model)? {
            value.call_method("model_dump", (), Some(&fields!(py,"exclude_none"=>true)))?
        } else if !value.is_instance_of::<PyType>()
            && self
                .dataclasses
                .call_method1("is_dataclass", (value,))?
                .is_truthy()?
        {
            let data = PyDict::new(py);
            for field in self
                .dataclasses
                .call_method1("fields", (value,))?
                .try_iter()?
            {
                let name = field?.getattr("name")?.extract::<String>()?;
                data.set_item(&name, value.getattr(name.as_str())?)?;
            }
            data.into_any()
        } else {
            value.clone()
        };
        if value.is_instance(&self.mapping)? {
            return self.mapping(&value, depth);
        }
        if value.is_instance(&self.sequence)? {
            let list = PyList::empty(py);
            for item in value.try_iter()?.take(self.items) {
                list.append(self.shape(&item?, depth + 1)?)?;
            }
            return Ok(fields!(py,"list"=>list).into_any());
        }
        self.scalar(&cut(value.str()?.as_any(), self.width)?)
    }
    fn mapping(&mut self, value: &Obj<'p>, depth: usize) -> PyResult<Obj<'p>> {
        let py = value.py();
        let selected = PyDict::new(py);
        let mut populated = 0;
        for item in value
            .call_method0("items")?
            .try_iter()?
            .take(self.remaining)
        {
            let pair = item?;
            let raw = pair.get_item(0)?.str()?;
            let child = pair.get_item(1)?;
            if child.is_none() || raw.eq("_dropped") {
                continue;
            }
            let normalized = raw
                .call_method0("strip")?
                .call_method0("lower")?
                .extract::<String>()?
                .replace(['-', '_', '.', ' '], "");
            if self
                .private
                .iter()
                .any(|suffix| normalized.ends_with(suffix))
            {
                continue;
            }
            let key = cut(&raw, self.width)?;
            if !selected.contains(&key)?
                && (child.is_instance_of::<PyString>()
                    || numeric(&child)
                    || child.is_instance(&self.date)?)
            {
                populated += 1;
            }
            selected.set_item(key, child)?;
            if populated >= self.items {
                break;
            }
        }
        let entries = PyList::empty(py);
        for (k, v) in selected.iter() {
            let (index, size) = self.slot(&k)?;
            entries.append((index, size, self.shape(&v, depth + 1)?))?;
        }
        Ok(fields!(py,"map"=>entries).into_any())
    }
    fn restore(&self, plan: &Obj<'p>) -> PyResult<Obj<'p>> {
        let py = plan.py();
        if plan.is_none() {
            return Ok(plan.clone());
        }
        if plan.is_instance_of::<PyInt>() {
            return self.values.get_item(plan.extract()?);
        }
        if let Ok(items) = plan.cast::<PyList>() {
            let rows = PyList::empty(py);
            for item in items.iter() {
                rows.append(self.restore(&item)?)?;
            }
            return Ok(rows.into_any());
        }
        let result = PyDict::new(py);
        for pair in plan.get_item("fields")?.try_iter()? {
            let pair = pair?;
            let key = self.values.get_item(pair.get_item(0)?.extract()?)?;
            result.set_item(key, self.restore(&pair.get_item(1)?)?)?;
        }
        let dropped = PyList::empty(py);
        for key in plan.get_item("dropped")?.try_iter()? {
            dropped.append(self.values.get_item(key?.extract()?)?)?;
        }
        if !dropped.is_empty() {
            result.set_item("_dropped", dropped)?;
        }
        Ok(result.into_any())
    }
}

#[pyfunction]
pub fn bound_details<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = value.py();
    let result = (|| {
        let mut slots = Slots::new(py)?;
        let root = slots.shape(value, 0)?;
        let plan = log_module(py)?.call_method(
            "local_policy",
            ("diagnostic_details",),
            Some(&fields!(py,"root"=>root)),
        )?;
        slots.restore(&plan)
    })();
    match result {
        Err(e)
            if e.is_instance_of::<PyOSError>(py)
                || e.is_instance_of::<PyValueError>(py)
                || e.is_instance_of::<PyRecursionError>(py)
                || e.is_instance_of::<PyOverflowError>(py) =>
        {
            Ok(none(py))
        }
        other => other,
    }
}

#[pyfunction(signature=(*parts))]
pub fn merge_details<'p>(parts: &Bound<'p, PyTuple>) -> PyResult<Obj<'p>> {
    let merged = PyDict::new(parts.py());
    for part in parts.iter() {
        let item = part.get_item(1)?;
        if !item.is_none() {
            merged.set_item(part.get_item(0)?, item)?;
        }
    }
    bound_details(&merged)
}
