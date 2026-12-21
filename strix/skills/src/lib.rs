//! File-backed Markdown catalog. Use the shared resolver for search order,
//! path equality and duplicate names. Only explicit templates are rendered.
use pyo3::{
    exceptions::{PyOSError, PyValueError},
    prelude::*,
    types::{PyDict, PyFrozenSet, PyList, PySet},
};

type Module<'p> = Bound<'p, PyModule>;
type Obj<'p> = Bound<'p, PyAny>;

#[pyfunction(pass_module)]
fn _candidate_skill_files<'p>(m: &Module<'p>, skill_name: &Obj<'p>) -> PyResult<Obj<'p>> {
    m.getattr("documents")?.call_method1(
        "document_matches",
        (
            m.call_method0("skill_search_dirs")?,
            m.getattr("_INTERNAL_SKILL_CATEGORIES")?,
            skill_name,
        ),
    )
}

fn templates(py: Python<'_>) -> PyResult<Obj<'_>> {
    let jinja = py.import("jinja2")?;
    let opts = PyDict::new(py);
    opts.set_item("autoescape", false)?;
    opts.set_item("undefined", jinja.getattr("StrictUndefined")?)?;
    for key in ["trim_blocks", "lstrip_blocks", "keep_trailing_newline"] {
        opts.set_item(key, true)?;
    }
    jinja.call_method("Environment", (), Some(&opts))
}

fn body<'p>(
    m: &Module<'p>,
    content: &Obj<'p>,
    file: &Obj<'p>,
    variables: &Bound<'p, PyDict>,
) -> PyResult<Obj<'p>> {
    let pair = m.call_method1("_parse_skill_content", (content, file))?;
    let body = pair.get_item(1)?;
    if !pair
        .get_item(0)?
        .call_method1("get", ("template",))?
        .eq("jinja")?
    {
        return Ok(body);
    }
    m.getattr("_SKILL_TEMPLATES")?
        .call_method1("from_string", (body,))?
        .call_method("render", (), Some(variables))
}

#[pyfunction(pass_module,signature=(skill_names,*,supports_images=true,coverage_tools=true))]
fn load_skills<'p>(
    m: &Module<'p>,
    skill_names: &Obj<'p>,
    supports_images: bool,
    coverage_tools: bool,
) -> PyResult<Bound<'p, PyDict>> {
    let py = m.py();
    let result = PyDict::new(py);
    if !m.call_method0("skill_search_dirs")?.is_truthy()? {
        return Ok(result);
    }
    let logger = m.getattr("logger")?;
    let read = PyDict::new(py);
    read.set_item("encoding", "utf-8")?;
    let vars = PyDict::new(py);
    vars.set_item("supports_images", supports_images)?;
    vars.set_item("coverage_tools", coverage_tools)?;
    for item in skill_names.try_iter()? {
        let name = item?;
        let matches = m.call_method1("_candidate_skill_files", (&name,))?;
        let file = match matches.len()? {
            0 => {
                logger.call_method1("warning", ("Skill not found: %s", &name))?;
                continue;
            }
            1 => matches.get_item(0)?,
            _ => {
                logger.call_method1(
                    "warning",
                    (
                        "Ambiguous skill name %s; use a category-qualified name",
                        &name,
                    ),
                )?;
                continue;
            }
        };
        let content = match file.call_method("read_text", (), Some(&read)) {
            Ok(content) => content,
            Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
                logger.call_method1(
                    "warning",
                    ("Failed to load skill %s: %s", &name, e.value(py)),
                )?;
                continue;
            }
            Err(e) => return Err(e),
        };
        let key = name.call_method1("rsplit", ("/", 1))?.get_item(-1)?;
        result.set_item(&key, body(m, &content, &file, &vars)?)?;
        logger.call_method1("debug", ("Loaded skill: %s -> %s", name, &key))?;
        m.call_method1("_track_skill_loaded", (key, file))?;
    }
    logger.call_method1("debug", ("load_skills: %d skill(s) resolved", result.len()))?;
    Ok(result)
}

#[pymodule(gil_used = true)]
fn skills(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let docs = py.import("strix.config")?.getattr("documents")?;
    m.add("documents", &docs)?;
    m.add(
        "get_strix_resource_path",
        py.import("strix.utils.resource_paths")?
            .getattr("get_strix_resource_path")?,
    )?;
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    m.add("_parse_skill_content", docs.getattr("parse_frontmatter")?)?;
    m.add("_SKILL_TEMPLATES", templates(py)?)?;
    m.add(
        "_INTERNAL_SKILL_CATEGORIES",
        PyFrozenSet::new(py, ["scan_modes", "coordination", "analysis"])?,
    )?;
    m.add("SKILLS_DIR_ENV", "STRIX_SKILLS_DIR")?;
    m.add("_EXTRA_SKILL_DIRS", PyList::empty(py))?;
    m.add("_PRIORITY_SKILL_DIRS", PySet::empty(py)?)?;
    m.add("_SKILL_METADATA_CACHE", PyDict::new(py))?;
    m.add("_LOADED_SKILLS", PySet::empty(py)?)?;
    for name in [
        "register_skill_dir",
        "registered_skill_dirs",
        "env_skill_dirs",
        "skill_search_dirs",
        "_document_index",
        "get_all_skill_names",
        "get_available_skills",
        "validate_requested_skills",
        "_track_skill_loaded",
        "get_loaded_skill_names",
        "skill_turn_limit",
    ] {
        m.add(name, docs.getattr(name)?)?;
    }
    m.add_function(wrap_pyfunction!(_candidate_skill_files, m)?)?;
    m.add_function(wrap_pyfunction!(load_skills, m)?)
}

#[test]
fn only_explicit_templates_expand_and_unknown_fields_are_errors() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "catalog_test")?;
        skills(&m)?;
        let vars = PyDict::new(py);
        vars.set_item("supports_images", false)?;
        let render = |text: &str| {
            body(
                &m,
                pyo3::types::PyString::new(py, text).as_any(),
                py.None().bind(py),
                &vars,
            )
        };
        assert!(render("{{ unknown }}\n")?.eq("{{ unknown }}\n")?);
        assert!(render("---\ntemplate: jinja\n---\n{{ supports_images }}\n")?.eq("False\n")?);
        let err = render("---\ntemplate: jinja\n---\n{{ unknown }}").unwrap_err();
        assert!(err
            .value(py)
            .is_instance(&py.import("jinja2")?.getattr("UndefinedError")?)?);
        Ok(())
    })
}
