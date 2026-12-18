#[macro_use]
#[path = "../../../interface/shared/api.rs"]
mod api;
use api::*;

use pyo3::types::{PyTuple, PyType};
use std::collections::HashSet;

#[pyfunction]
fn _aliases_for(finfo: &Obj<'_>) -> PyResult<Vec<String>> {
    let mut aliases = Vec::new();
    let alias = finfo.getattr("alias")?;
    if alias.is_truthy()? {
        aliases.push(alias.extract()?);
    }
    let validation = finfo.getattr("validation_alias")?;
    if validation.is_instance(&finfo.py().import("pydantic")?.getattr("AliasChoices")?)? {
        for choice in validation.getattr("choices")?.try_iter()? {
            let choice = choice?;
            if choice.is_instance_of::<PyString>() {
                aliases.push(choice.extract()?);
            }
        }
    } else if validation.is_instance_of::<PyString>() {
        aliases.push(validation.extract()?);
    }
    Ok(aliases)
}

#[pyfunction]
fn _is_dict_field(finfo: &Obj<'_>) -> PyResult<bool> {
    let py = finfo.py();
    let typing = py.import("typing")?;
    let annotation = finfo.getattr("annotation")?;
    let origin = typing.call_method1("get_origin", (&annotation,))?;
    let candidates = if origin.is(typing.getattr("Union")?)
        || origin.is(py.import("types")?.getattr("UnionType")?)
    {
        typing.call_method1("get_args", (annotation,))?
    } else {
        PyTuple::new(py, [annotation])?.into_any()
    };
    let dict = py.get_type::<PyDict>();
    for item in candidates.try_iter()? {
        let ty = item?;
        if ty.is(&dict) || typing.call_method1("get_origin", (ty,))?.is(&dict) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction(pass_module)]
fn _schema<'p>(m: &Module<'p>) -> PyResult<Bound<'p, PyList>> {
    let py = m.py();
    let fields = PyList::empty(py);
    let base = py.import("pydantic")?.getattr("BaseModel")?;
    for (section, info) in m
        .getattr("Settings")?
        .getattr("model_fields")?
        .cast::<PyDict>()?
        .iter()
    {
        let model = info.getattr("annotation")?;
        let Ok(ty) = model.cast::<PyType>() else {
            continue;
        };
        if !ty.is_subclass(&base)? {
            continue;
        }
        for (name, field) in model.getattr("model_fields")?.cast::<PyDict>()?.iter() {
            let aliases: Vec<_> = _aliases_for(&field)?
                .iter()
                .map(|v| v.to_uppercase())
                .collect();
            fields.append(kw!(py,"section"=>&section,"name"=>name,"aliases"=>aliases,"object"=>_is_dict_field(&field)?))?;
        }
    }
    Ok(fields)
}

#[pyfunction(pass_module,signature=(path,*,persist))]
fn _settings_file<'p>(m: &Module<'p>, path: &Obj<'p>, persist: bool) -> PyResult<Map<'p>> {
    let py = m.py();
    let fields = m.call_method0("_schema")?;
    let mut known = HashSet::new();
    let mut compare = HashSet::new();
    for field in fields.try_iter()? {
        let field = field?;
        let connection = field.get_item("section")?.eq("llm")?
            && matches!(
                field.get_item("name")?.extract::<String>()?.as_str(),
                "model" | "api_key" | "api_base"
            );
        for alias in field.get_item("aliases")?.try_iter()? {
            let key = alias?.extract::<String>()?;
            if connection {
                compare.insert(key.clone());
            }
            known.insert(key);
        }
    }
    // During reads the worker only needs presence for non-connection settings.
    let environment = PyDict::new(py);
    for item in py
        .import("os")?
        .getattr("environ")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = item?;
        let key = pair.get_item(0)?.call_method0("upper")?;
        let Ok(name) = key.extract::<String>() else {
            continue;
        };
        if known.contains(&name) {
            if persist || compare.contains(&name) {
                environment.set_item(key, pair.get_item(1)?)?;
            } else {
                environment.set_item(key, py.None())?;
            }
        }
    }
    let data = kw!(py,"path"=>path.call_method0("absolute")?.str()?,"persist"=>persist,"fields"=>fields,"environment"=>environment);
    let result = m.call_method("local_policy", ("settings",), Some(&kw!(py,"data"=>data)))?;
    if persist {
        return Ok(PyDict::new(py));
    }
    result
        .cast_into::<PyDict>()
        .map_err(|_| PyOSError::new_err("Invalid native settings response"))
}

#[pyfunction(pass_module)]
fn _read_json_overrides<'p>(m: &Module<'p>, path: &Obj<'p>) -> PyResult<Map<'p>> {
    if path.call_method0("exists")?.is_truthy()? {
        _settings_file(m, path, false)
    } else {
        Ok(PyDict::new(m.py()))
    }
}

fn source<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let path = m.getattr("_override")?;
    if path.is_truthy()? {
        Ok(path)
    } else {
        m.getattr("_DEFAULT_PATH")
    }
}

#[pyfunction(pass_module)]
fn load_settings<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let cached = m.getattr("_cached")?;
    if !cached.is_none() {
        return Ok(cached);
    }
    let path = source(m)?;
    let kwargs = _read_json_overrides(m, &path)?;
    let settings = m.getattr("Settings")?.call((), Some(&kwargs))?;
    m.setattr("_cached", &settings)?;
    let mut count = 0;
    for (_, v) in kwargs.iter() {
        count += v.len()?;
    }
    m.getattr("logger")?.call_method1(
        "debug",
        (
            "load_settings: resolved (override=%s, file_used=%s, json_keys=%d)",
            !m.getattr("_override")?.is_none(),
            path.call_method0("exists")?,
            count,
        ),
    )?;
    Ok(settings)
}

#[pyfunction(pass_module)]
fn apply_config_override(m: &Module<'_>, path: &Obj<'_>) -> PyResult<()> {
    m.setattr("_override", path)?;
    m.setattr("_cached", m.py().None())?;
    m.getattr("logger")?
        .call_method1("info", ("config override applied: %s", path))?;
    Ok(())
}

#[pyfunction(pass_module)]
fn persist_current(m: &Module<'_>) -> PyResult<()> {
    load_settings(m)?;
    _settings_file(m, &source(m)?, true)?;
    Ok(())
}

#[pymodule(gil_used = true)]
fn loader(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", ("strix.config.loader",))?,
    )?;
    m.add(
        "Settings",
        py.import("strix.config.settings")?.getattr("Settings")?,
    )?;
    m.add(
        "local_policy",
        py.import("strix.utils.local_policy")?
            .getattr("local_policy")?,
    )?;
    m.add("_DEFAULT_PATH", private_path(py, "cli-config.json")?)?;
    m.add("_cached", py.None())?;
    m.add("_override", py.None())?;
    let schema = wrap_pyfunction!(_schema, m)?;
    m.add(
        "_schema",
        py.import("functools")?.call_method1("cache", (schema,))?,
    )?;
    export!(
        m,
        _aliases_for,
        _is_dict_field,
        _settings_file,
        _read_json_overrides,
        load_settings,
        apply_config_override,
        persist_current
    )
}

#[test]
fn field_aliases_match_pydantic_order() -> PyResult<()> {
    Python::attach(|py| {
        let field = py.import("pydantic.fields")?.getattr("FieldInfo")?;
        assert!(_aliases_for(&field.call0()?)?.is_empty());
        let direct = field.call((), Some(&kw!(py,"alias"=>"SIMPLE_ALIAS")))?;
        assert_eq!(_aliases_for(&direct)?, ["SIMPLE_ALIAS"]);
        let pydantic = py.import("pydantic")?;
        let choices = pydantic.call_method1("AliasChoices", ("FIRST", "SECOND"))?;
        let multi = pydantic.call_method(
            "Field",
            (),
            Some(&kw!(py,"default"=>py.None(),"validation_alias"=>choices)),
        )?;
        assert_eq!(_aliases_for(&multi)?, ["FIRST", "SECOND"]);
        let single = pydantic.call_method(
            "Field",
            (),
            Some(&kw!(py,"default"=>py.None(),"validation_alias"=>"STR_ALIAS")),
        )?;
        assert_eq!(_aliases_for(&single)?, ["STR_ALIAS"]);
        Ok(())
    })
}
