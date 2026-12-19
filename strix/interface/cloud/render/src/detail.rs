use super::*;

fn lossless(v: &Obj<'_>) -> PyResult<String> {
    let lines = v.str()?.call_method1("split", ("\n",))?;
    let mut result = Vec::new();
    for line in lines.try_iter()? {
        result.push(literal(&line?)?);
    }
    Ok(result.join("\n"))
}

fn inline(v: &Obj<'_>, limits: &Obj<'_>) -> PyResult<String> {
    if v.is_none() || v.is_instance_of::<PyBool>() {
        return table::cell(v, usize::MAX);
    }
    let text = lossless(v)?;
    if text.chars().count() > limits.get_item("width")?.extract::<usize>()? {
        let prefix = text
            .chars()
            .take(limits.get_item("prefix")?.extract()?)
            .collect::<String>();
        return Ok(format!("{prefix}{}", limits.get_item("suffix")?));
    }
    Ok(text)
}

fn parts(tokens: &Obj<'_>, values: &Obj<'_>, width: usize) -> PyResult<String> {
    let mut text = String::new();
    for part in tokens.try_iter()? {
        let part = part?;
        if part.is_instance_of::<PyInt>() {
            text.push_str(&table::cell(&values.get_item(part)?, width)?);
        } else {
            text.push_str(&part.extract::<String>()?);
        }
    }
    Ok(text)
}

fn shape<'a>(v: &Obj<'a>, preview: usize) -> PyResult<(Map<'a>, Obj<'a>)> {
    let py = v.py();
    let values = PyList::empty(py);
    let fields = |item: Obj<'a>| -> PyResult<List<'a>> {
        let keys = PyList::empty(py);
        for (k, val) in item.cast::<PyDict>()? {
            if !val.is_none() && !nested(&val) {
                keys.append((k, values.len(), val.is_truthy()?))?;
                values.append(val)?;
            }
        }
        Ok(keys)
    };
    let info = kwargs!(py,"size"=>v.len()?);
    if record(v) {
        info.set_item("kind", "object")?;
        info.set_item("fields", fields(v.clone())?)?;
    } else if v.cast::<PyList>()?.iter().any(|item| nested(&item)) {
        let rows = PyList::empty(py);
        for row in v.cast::<PyList>()?.iter().filter(record).take(preview) {
            rows.append(fields(row)?)?;
        }
        info.set_item("kind", "records")?;
        info.set_item("rows", rows)?;
    } else {
        info.set_item("kind", "list")?;
        return Ok((info, v.clone()));
    }
    Ok((info, values.into_any()))
}

fn previews<'a>(data: &Map<'a>, keys: &Obj<'a>, limits: &Obj<'a>) -> PyResult<Map<'a>> {
    let py = data.py();
    let answers = PyDict::new(py);
    if !keys.is_truthy()? {
        return Ok(answers);
    }
    let mut values = Vec::new();
    let shapes = PyList::empty(py);
    for key in keys.try_iter()? {
        let key = key?;
        let (info, slots) = shape(
            &data.as_any().get_item(&key)?,
            limits.get_item("preview")?.extract()?,
        )?;
        shapes.append(info)?;
        values.push((key, slots));
    }
    let plans = policy("previews", kwargs!(py,"data"=>shapes))?;
    if plans.len()? != values.len() {
        return Err(PyValueError::new_err("Bad preview count"));
    }
    for (i, (key, slots)) in values.into_iter().enumerate() {
        answers.set_item(
            key,
            parts(
                &plans.get_item(i)?,
                &slots,
                limits.get_item("cell")?.extract()?,
            )?,
        )?;
    }
    Ok(answers)
}

fn metric<'a>(v: &Obj<'a>, depth: usize, values: &List<'a>) -> PyResult<Map<'a>> {
    let py = v.py();
    if record(v) {
        if depth == 0 {
            return Ok(kwargs!(py,"items"=>v.len()?));
        }
        let group = PyList::empty(py);
        for (k, item) in v.cast::<PyDict>()? {
            group.append((k, metric(&item, depth - 1, values)?))?;
        }
        return Ok(kwargs!(py,"group"=>group));
    }
    let i = values.len();
    if list(v) {
        if v.cast::<PyList>()?.iter().any(|item| nested(&item)) {
            return Ok(kwargs!(py,"points"=>v.len()?));
        }
        values.append(v)?;
        return Ok(kwargs!(py,"list"=>kwargs!(py,"slot"=>i,"size"=>v.len()?)));
    }
    values.append(v)?;
    Ok(kwargs!(py,"scalar"=>i))
}

fn two_columns<'a>(py: Python<'a>, key: &str) -> PyResult<Obj<'a>> {
    let table = py.import("rich.table")?.call_method(
        "Table",
        (),
        Some(
            &kwargs!(py,"show_header"=>false,"show_edge"=>false,"box"=>py.None(),"padding"=>(0,2)),
        ),
    )?;
    table.call_method(
        "add_column",
        (key,),
        Some(&kwargs!(py,"style"=>"bold cyan","no_wrap"=>key=="field")),
    )?;
    table.call_method(
        "add_column",
        ("value",),
        Some(&kwargs!(py,"overflow"=>"fold")),
    )?;
    Ok(table)
}

impl Display<'_> {
    pub(super) fn detail(&self, data: &Map<'_>) -> PyResult<()> {
        let py = data.py();
        let fields = PyList::empty(py);
        for (k, v) in data {
            if !v.is_none() {
                fields.append((k, !nested(&v)))?;
            }
        }
        let plan = policy("detail", kwargs!(py,"fields"=>fields))?;
        let table = two_columns(py, "field")?;
        let limits = plan.get_item("limits")?;
        let summaries = previews(data, &plan.get_item("nested")?, &limits)?;
        let labels = plan.get_item("labels")?;
        for key in plan.get_item("inline")?.try_iter()? {
            let key = key?;
            let text = match summaries.get_item(&key)? {
                Some(summary) => summary.extract::<String>()?,
                None => inline(&data.as_any().get_item(&key)?, &limits)?,
            };
            table.call_method1(
                "add_row",
                (
                    escape(py, &labels.get_item(&key)?.extract::<String>()?)?,
                    escape(py, &text)?,
                ),
            )?;
        }
        if table.getattr("row_count")?.is_truthy()? {
            self.0.call_method1("print", (table,))?;
        }
        for key in plan.get_item("lossless")?.try_iter()? {
            let key = key?;
            self.print(&format!("{}:", labels.get_item(&key)?), "bold cyan")?;
            self.wrapped(&lossless(&data.as_any().get_item(key)?)?, false)?;
        }
        for line in plan.get_item("footer")?.extract::<Vec<String>>()? {
            self.print(&line, "dim")?;
        }
        Ok(())
    }
    pub(super) fn analytics(&self, data: &Obj<'_>, depth: usize) -> PyResult<()> {
        let py = data.py();
        let values = PyList::empty(py);
        let plan = policy("metrics", kwargs!(py,"data"=>metric(data,depth,&values)?))?;
        let table = two_columns(py, "metric")?;
        for row in plan.get_item("rows")?.try_iter()? {
            let row = row?;
            let source = row.get_item(1)?;
            let slots = if source.is_none() {
                values.clone().into_any()
            } else {
                values.as_any().get_item(source)?
            };
            let value = parts(&row.get_item(2)?, &slots, plan.get_item("cell")?.extract()?)?;
            table.call_method1(
                "add_row",
                (
                    escape(py, &row.get_item(0)?.extract::<String>()?)?,
                    escape(py, &value)?,
                ),
            )?;
        }
        self.0.call_method1("print", (table,))?;
        self.print(&plan.get_item("footer")?.extract::<String>()?, "dim")
    }
    pub(super) fn manifest(&self, data: &Obj<'_>) -> PyResult<()> {
        let py = data.py();
        let source = get(data, "source")?;
        let manifest = if record(&source) { &source } else { data };
        let summary = manifest.cast::<PyDict>()?.copy()?;
        let files = summary.call_method1("pop", ("files", py.None()))?;
        self.detail(&summary)?;
        if let Ok(files) = files.cast::<PyList>() {
            let size = py
                .import("builtins")?
                .call_method1("format", (files.len(), ","))?;
            self.0
                .call_method1("print", (format!("\n[bold]Selected files ({size})[/]"),))?;
            for path in files.iter() {
                self.wrapped(
                    &format!("  {}", markup(py, &path.str()?.extract::<String>()?)?),
                    true,
                )?;
            }
        }
        Ok(())
    }
}
