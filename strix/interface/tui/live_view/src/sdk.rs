use super::*;
use pyo3::types::PyBool;

fn raw<'p>(v: &Obj<'p>, key: &str) -> PyResult<Obj<'p>> {
    if v.is_instance_of::<PyDict>() {
        get(v, key)
    } else {
        attr(v, key)
    }
}

pub fn message(item: &Obj<'_>) -> PyResult<String> {
    let content = raw(&attr(item, "raw_item")?, "content")?;
    let mut result = String::new();
    let mut append = |v: Obj<'_>| -> PyResult<()> {
        let part = if v.is_instance_of::<PyString>() {
            v
        } else {
            raw(&v, "text")?
        };
        if part.is_instance_of::<PyString>() {
            result.push_str(&text(&part)?);
        }
        Ok(())
    };
    if let Ok(list) = content.cast::<PyList>() {
        for v in list.iter() {
            append(v)?;
        }
    } else {
        append(content)?;
    }
    Ok(result)
}

fn parsed<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    if !value.is_instance_of::<PyString>() {
        return Ok(value.clone());
    }
    let py = value.py();
    let json = py.import("json")?;
    match json.call_method1("loads", (value,)) {
        Err(e) if e.is_instance(py, &json.getattr("JSONDecodeError")?) => Ok(value.clone()),
        other => other,
    }
}

pub fn tool<'p>(item: &Obj<'p>, output: bool) -> PyResult<Map<'p>> {
    let py = item.py();
    let source = attr(item, "raw_item")?;
    let mut id = raw(&source, "call_id")?;
    if !id.is_truthy()? {
        id = raw(&source, "id")?;
    }
    if !id.is_truthy()? {
        id = py.import("builtins")?.call_method1("id", (item,))?;
    }
    let mut name = raw(&source, "name")?;
    if !name.is_truthy()? {
        name = raw(&source, "type")?;
    }
    if !output && !name.is_truthy()? {
        name = attr(item, "title")?;
    }
    let name = if name.is_truthy()? {
        text(&name)?
    } else {
        "tool".into()
    };
    let data = kw!(py,"call_id"=>text(&id)?,"tool_name"=>name);
    if output {
        data.set_item(
            "output",
            py.import("builtins")?
                .call_method1("getattr", (item, "output", raw(&source, "output")?))?,
        )?;
    } else {
        let args = parsed(&raw(&source, "arguments")?)?;
        data.set_item(
            "args",
            if args.is_instance_of::<PyDict>() {
                args
            } else {
                PyDict::new(py).into_any()
            },
        )?;
    }
    Ok(data)
}

fn image_url<'p>(value: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    if let Ok(items) = value.cast::<PyList>() {
        for block in items.iter() {
            if let Some(url) = image_url(&block)? {
                return Ok(Some(url));
            }
        }
        return Ok(None);
    }
    let url = if value.is_instance_of::<PyDict>() {
        if !matches!(
            get(value, "type")?.extract::<String>().as_deref(),
            Ok("image" | "input_image" | "output_image")
        ) {
            return Ok(None);
        }
        get(value, "image_url")?
    } else if value.is_instance(
        &value
            .py()
            .import("agents.tool")?
            .getattr("ToolOutputImage")?,
    )? {
        value.getattr("image_url")?
    } else {
        return Ok(None);
    };
    Ok((url.is_instance_of::<PyString>()
        && url
            .call_method1("startswith", ("data:image/",))?
            .is_truthy()?)
    .then_some(url))
}

pub fn result<'p>(output: &Obj<'p>) -> PyResult<(Obj<'p>, &'static str)> {
    let py = output.py();
    let mut value = parsed(output)?;
    if let Some(url) = image_url(&value)? {
        value = kw!(py,"type"=>"image","image_url"=>url).into_any();
    }
    let failed =
        value.is_instance_of::<PyDict>() && get(&value, "success")?.is(PyBool::new(py, false));
    Ok((value, if failed { "failed" } else { "completed" }))
}
