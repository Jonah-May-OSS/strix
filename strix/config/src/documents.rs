//! Read-only Markdown catalog. Keep pathlib's platform-specific sorting,
//! globbing and path equality, and use the same safe YAML scalar conversions.
use pyo3::{
    exceptions::{PyOSError, PyValueError},
    prelude::*,
    types::{PyDict, PyList, PySet, PySlice, PyString},
};
use std::collections::BTreeSet;
type Obj<'p> = Bound<'p, PyAny>;
type Dict<'p> = Bound<'p, PyDict>;
const FRONT: &str = r"^---\s*\n(?P<body>.*?)\n---\s*\n";

fn logger(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("logging")?
        .call_method1("getLogger", ("strix.skills",))
}

#[pyfunction(signature=(content,source=None))]
fn parse_frontmatter<'p>(
    content: &Bound<'p, PyString>,
    source: Option<&Obj<'p>>,
) -> PyResult<(Dict<'p>, Obj<'p>)> {
    let py = content.py();
    let re = py.import("re")?;
    let boundary = re.call_method1("match", (FRONT, content, re.getattr("DOTALL")?))?;
    let meta = PyDict::new(py);
    if boundary.is_none() {
        return Ok((meta, content.call_method0("lstrip")?));
    }
    let end = boundary.call_method0("end")?.extract::<isize>()?;
    let body = content
        .get_item(PySlice::new(py, end, content.len()? as isize, 1))?
        .call_method0("lstrip")?;
    let label = source
        .cloned()
        .unwrap_or_else(|| PyString::new(py, "<content>").into_any());
    let yaml = py.import("yaml")?;
    let parsed = match yaml.call_method1("safe_load", (boundary.call_method1("group", ("body",))?,))
    {
        Ok(data) => data,
        Err(err) if err.value(py).is_instance(&yaml.getattr("YAMLError")?)? => {
            logger(py)?.call_method1(
                "warning",
                (
                    "Failed to parse skill frontmatter %s: %s",
                    &label,
                    err.value(py),
                ),
            )?;
            py.None().into_bound(py)
        }
        Err(err) => return Err(err),
    };
    if let Ok(fields) = parsed.cast::<PyDict>() {
        for (key, value) in fields.iter() {
            if value.is_none() {
                meta.set_item(key.str()?, "")?;
            } else {
                meta.set_item(key.str()?, value.str()?)?;
            }
        }
    } else {
        logger(py)?.call_method1("warning", ("Skill frontmatter is not a mapping: %s", label))?;
    }
    Ok((meta, body))
}

fn metadata<'p>(path: &Obj<'p>, cache: &Dict<'p>) -> PyResult<Dict<'p>> {
    let py = path.py();
    let stat = match path.call_method0("stat") {
        Ok(v) => v,
        Err(e) if e.is_instance_of::<PyOSError>(py) => {
            logger(py)?.call_method1(
                "warning",
                ("Skill file disappeared while reading metadata: %s", path),
            )?;
            return Ok(PyDict::new(py));
        }
        Err(e) => return Err(e),
    };
    let key = (path, stat.getattr("st_mtime_ns")?, stat.getattr("st_size")?);
    if let Some(hit) = cache.get_item(key.clone())? {
        return Ok(hit.cast_into()?);
    }
    let content = match path.call_method1("read_text", ("utf-8",)) {
        Ok(v) => v,
        Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
            logger(py)?.call_method1("warning", ("Failed to read skill metadata: %s", path))?;
            return Ok(PyDict::new(py));
        }
        Err(e) => return Err(e),
    };
    let (meta, _) = parse_frontmatter(content.cast()?, Some(path))?;
    cache.set_item(key, &meta)?;
    Ok(meta)
}

fn sorted<'p>(paths: Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    Ok(paths
        .py()
        .import("builtins")?
        .call_method1("sorted", (paths,))?
        .cast_into()?)
}

fn add_files<'p>(index: &Dict<'p>, dir: &Obj<'p>, category: &str, root: bool) -> PyResult<()> {
    for file in sorted(dir.call_method1("glob", ("*.md",))?)?.iter() {
        if root {
            let name = file.getattr("name")?;
            if name.eq("README.md")? || name.call_method1("startswith", ("__",))?.is_truthy()? {
                continue;
            }
        }
        let key = (category, file.getattr("stem")?);
        // "root" denotes a top-level document. A directory of the same
        // name contributes keys for validation but cannot shadow a root file.
        if category == "root" && !root {
            if !index.contains(key.clone())? {
                index.set_item(key, dir.py().None())?;
            }
        } else if index.get_item(key.clone())?.is_none_or(|v| v.is_none()) {
            index.set_item(key, file)?;
        }
    }
    Ok(())
}

/// First occurrence of a category/name pair wins. Directory order is
/// significant for overrides and file order is significant for CLI output.
#[pyfunction]
fn index_documents<'p>(roots: &Obj<'p>, hidden: &Obj<'p>) -> PyResult<Dict<'p>> {
    let out = PyDict::new(roots.py());
    for root in roots.try_iter()? {
        let root = root?;
        add_files(&out, &root, "root", true)?;
        for dir in sorted(root.call_method0("iterdir")?)?.iter() {
            if !dir.call_method0("is_dir")?.is_truthy()? {
                continue;
            }
            let category = dir.getattr("name")?.extract::<String>()?;
            if category.starts_with("__") || hidden.contains(&category)? {
                continue;
            }
            add_files(&out, &dir, &category, false)?;
        }
    }
    Ok(out)
}

#[pyfunction]
fn catalog_rows<'p>(index: &Dict<'p>, priority: &Obj<'p>, cache: &Dict<'p>) -> PyResult<Dict<'p>> {
    let py = index.py();
    let grouped = PyDict::new(py);
    for (key, path) in index.iter() {
        let (group, name) = key.extract::<(String, String)>()?;
        if path.is_none() || !path.call_method0("exists")?.is_truthy()? {
            logger(py)?.call_method1(
                "warning",
                (
                    "Skill disappeared while gathering available skills: %s/%s",
                    group,
                    name,
                ),
            )?;
            continue;
        }
        let meta = metadata(&path, cache)?;
        let description = meta
            .call_method1("get", ("description", ""))?
            .call_method0("split")?;
        let row = PyDict::new(py);
        row.set_item("name", name)?;
        row.set_item(
            "description",
            PyString::new(py, " ").call_method1("join", (description,))?,
        )?;
        let mut preferred = false;
        for parent in priority.try_iter()? {
            if path
                .call_method1("is_relative_to", (parent?,))?
                .is_truthy()?
            {
                preferred = true;
                break;
            }
        }
        row.set_item("priority", preferred)?;
        let entries = match grouped.get_item(&group)? {
            Some(v) => v.cast_into::<PyList>()?,
            None => {
                let rows = PyList::empty(py);
                grouped.set_item(&group, &rows)?;
                rows
            }
        };
        entries.append(row)?;
    }
    Ok(grouped)
}

#[pyfunction]
fn document_names<'p>(index: &Dict<'p>) -> PyResult<Bound<'p, PySet>> {
    let names = PySet::empty(index.py())?;
    for (key, _) in index.iter() {
        names.add(key.get_item(1)?)?;
    }
    Ok(names)
}

#[pyfunction]
fn validate_names(index: &Dict<'_>, requested: Vec<String>) -> PyResult<Option<String>> {
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for (key, _) in index.iter() {
        let (category, name) = key.extract::<(String, String)>()?;
        keys.insert(format!("{category}/{name}"));
        if !names.insert(name.clone()) {
            duplicates.insert(name);
        }
    }
    let mut unknown = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
    for name in requested {
        if !names.contains(&name) && !keys.contains(&name) {
            unknown.insert(name);
        } else if !name.contains('/') && duplicates.contains(&name) {
            ambiguous.insert(name);
        }
    }
    let display = |set: BTreeSet<String>| -> PyResult<String> {
        Ok(PyList::new(index.py(), set)?.repr()?.to_string())
    };
    if !unknown.is_empty() {
        return Ok(Some(format!(
            "Invalid skill name(s): {}. Available skills: {}",
            display(unknown)?,
            display(names)?
        )));
    }
    if !ambiguous.is_empty() {
        return Ok(Some(format!(
            "Ambiguous skill name(s): {}. Use category-qualified names from: {}",
            display(ambiguous)?,
            display(keys)?
        )));
    }
    Ok(None)
}

/// Read the live environment on each call. Use pathlib for home expansion
/// and equality so case-insensitive paths deduplicate correctly on Windows.
#[pyfunction]
fn configured_dirs<'p>(
    py: Python<'p>,
    variable: &str,
) -> PyResult<Bound<'p, pyo3::types::PyTuple>> {
    let os = py.import("os")?;
    let raw = os.getattr("environ")?.call_method1("get", (variable, ""))?;
    let path = py.import("pathlib")?.getattr("Path")?;
    let dirs = PyList::empty(py);
    for item in raw
        .call_method1("split", (os.getattr("pathsep")?,))?
        .try_iter()?
    {
        let entry = item?.call_method0("strip")?;
        if !entry.is_truthy()? {
            continue;
        }
        let dir = path.call1((entry,))?.call_method0("expanduser")?;
        if !dirs.contains(&dir)? {
            dirs.append(dir)?;
        }
    }
    Ok(dirs.to_tuple())
}

// Read the public catalog state at call time. Profiles can replace
// directory lists or invalidate the metadata cache without a module reload.
fn catalog(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.skills")
}

/// Match configured turn allowances by file identity, preserving pathlib's
/// platform rules for bare and qualified names. No match means no soft cap.
#[pyfunction]
fn skill_turn_limit<'p>(skill_names: &Obj<'p>, turn_limits: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let py = skill_names.py();
    let candidates = catalog(py)?.getattr("_candidate_skill_files")?;
    let files = PySet::empty(py)?;
    for name in skill_names.try_iter()? {
        files.call_method1("update", (candidates.call1((name?,))?,))?;
    }
    let mut best: Option<Obj<'p>> = None;
    for entry in turn_limits.call_method0("items")?.try_iter()? {
        let entry = entry?;
        let paths = candidates.call1((entry.get_item(0)?,))?;
        if files.call_method1("isdisjoint", (paths,))?.is_truthy()? {
            continue;
        }
        let limit = entry.get_item(1)?;
        if let Some(previous) = &best {
            if !limit.gt(previous)? {
                continue;
            }
        }
        best = Some(limit);
    }
    Ok(best)
}

/// Register a directory ahead of the built-in Markdown catalog. The most
/// recently registered directory takes precedence. Priority directories are
/// grouped with the operator's own documents when listing the catalog.
#[pyfunction(signature=(path,*,priority=false))]
fn register_skill_dir(path: &Obj<'_>, priority: bool) -> PyResult<()> {
    let m = catalog(path.py())?;
    register_dir(
        path,
        m.getattr("_EXTRA_SKILL_DIRS")?.cast()?,
        m.getattr("_PRIORITY_SKILL_DIRS")?.cast()?,
        priority,
    )
}

#[pyfunction]
fn registered_skill_dirs(py: Python<'_>) -> PyResult<Bound<'_, pyo3::types::PyTuple>> {
    let roots = catalog(py)?
        .getattr("_EXTRA_SKILL_DIRS")?
        .cast_into::<PyList>()?;
    let copy = roots.get_slice(0, roots.len());
    copy.reverse()?;
    Ok(copy.to_tuple())
}

#[pyfunction]
fn env_skill_dirs(py: Python<'_>) -> PyResult<Bound<'_, pyo3::types::PyTuple>> {
    configured_dirs(
        py,
        &catalog(py)?
            .getattr("SKILLS_DIR_ENV")?
            .extract::<String>()?,
    )
}

/// Return existing directories in priority order with packaged files last.
#[pyfunction]
fn skill_search_dirs(py: Python<'_>) -> PyResult<Bound<'_, pyo3::types::PyTuple>> {
    let m = catalog(py)?;
    search_dirs(
        &m.call_method0("registered_skill_dirs")?,
        &m.call_method0("env_skill_dirs")?,
        &m.call_method1("get_strix_resource_path", ("skills",))?,
    )
}

#[pyfunction]
fn _document_index(py: Python<'_>) -> PyResult<Dict<'_>> {
    let m = catalog(py)?;
    index_documents(
        &m.call_method0("skill_search_dirs")?,
        &m.getattr("_INTERNAL_SKILL_CATEGORIES")?,
    )
}

#[pyfunction]
fn get_all_skill_names(py: Python<'_>) -> PyResult<Bound<'_, PySet>> {
    document_names(catalog(py)?.call_method0("_document_index")?.cast()?)
}

#[pyfunction]
fn get_available_skills(py: Python<'_>) -> PyResult<Dict<'_>> {
    let m = catalog(py)?;
    let priority = m
        .getattr("_PRIORITY_SKILL_DIRS")?
        .call_method1("union", (m.call_method0("env_skill_dirs")?,))?;
    catalog_rows(
        m.call_method0("_document_index")?.cast()?,
        &priority,
        m.getattr("_SKILL_METADATA_CACHE")?.cast()?,
    )
}

/// Return a diagnostic for unknown names or requests above the given limit.
#[pyfunction(signature=(skill_list,max_skills=Some(5)))]
fn validate_requested_skills(
    skill_list: &Bound<'_, PyList>,
    max_skills: Option<i64>,
) -> PyResult<Option<String>> {
    validate_requested(
        skill_list,
        max_skills,
        &catalog(skill_list.py())?.getattr("_document_index")?,
    )
}

/// Do not disclose custom document names in usage telemetry.
#[pyfunction]
fn _track_skill_loaded(skill_name: &str, file_path: &Obj<'_>) -> PyResult<()> {
    let m = catalog(file_path.py())?;
    let builtin = m.call_method1("get_strix_resource_path", ("skills",))?;
    let label = if file_path
        .call_method1("is_relative_to", (builtin,))?
        .is_truthy()?
    {
        skill_name
    } else {
        "custom"
    };
    m.getattr("_LOADED_SKILLS")?.cast::<PySet>()?.add(label)
}

#[pyfunction]
fn get_loaded_skill_names(py: Python<'_>) -> PyResult<Bound<'_, PyList>> {
    sorted(catalog(py)?.getattr("_LOADED_SKILLS")?)
}

pub(super) fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "strix.config.documents")?;
    m.setattr("__package__", "strix.config")?;
    m.add_function(wrap_pyfunction!(skill_turn_limit, &m)?)?;
    m.add_function(wrap_pyfunction!(register_skill_dir, &m)?)?;
    m.add_function(wrap_pyfunction!(registered_skill_dirs, &m)?)?;
    m.add_function(wrap_pyfunction!(env_skill_dirs, &m)?)?;
    m.add_function(wrap_pyfunction!(skill_search_dirs, &m)?)?;
    m.add_function(wrap_pyfunction!(_document_index, &m)?)?;
    m.add_function(wrap_pyfunction!(get_all_skill_names, &m)?)?;
    m.add_function(wrap_pyfunction!(get_available_skills, &m)?)?;
    m.add_function(wrap_pyfunction!(validate_requested_skills, &m)?)?;
    m.add_function(wrap_pyfunction!(_track_skill_loaded, &m)?)?;
    m.add_function(wrap_pyfunction!(get_loaded_skill_names, &m)?)?;
    m.add_function(wrap_pyfunction!(configured_dirs, &m)?)?;
    m.add_function(wrap_pyfunction!(register_dir, &m)?)?;
    m.add_function(wrap_pyfunction!(search_dirs, &m)?)?;
    m.add_function(wrap_pyfunction!(document_matches, &m)?)?;
    m.add_function(wrap_pyfunction!(validate_requested, &m)?)?;
    m.add_function(wrap_pyfunction!(parse_frontmatter, &m)?)?;
    m.add_function(wrap_pyfunction!(index_documents, &m)?)?;
    m.add_function(wrap_pyfunction!(catalog_rows, &m)?)?;
    m.add_function(wrap_pyfunction!(document_names, &m)?)?;
    m.add_function(wrap_pyfunction!(validate_names, &m)?)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item("strix.config.documents", &m)?;
    parent.add("documents", m)
}

#[test]
fn qualified_names_disambiguate_and_invalid_names_take_priority() -> PyResult<()> {
    Python::attach(|py| {
        let index = PyDict::new(py);
        index.set_item(("b", "abc"), 1)?;
        index.set_item(("a", "abc"), 2)?;
        assert_eq!(document_names(&index)?.len(), 1);
        assert!(validate_names(&index, vec!["a/abc".into()])?.is_none());
        assert!(validate_names(&index, vec!["abc".into()])?
            .unwrap()
            .ends_with("['a/abc', 'b/abc']"));
        assert!(
            validate_names(&index, vec!["abc".into(), "missing".into()])?
                .unwrap()
                .starts_with("Invalid")
        );
        Ok(())
    })
}

#[test]
fn frontmatter_preserves_unicode_and_normalizes_yaml_scalars() -> PyResult<()> {
    Python::attach(|py| {
        let source = PyString::new(
            py,
            "---\r\ndescription: 🦉\r\nempty: null\r\nn: 7\r\n---\r\n  β\n",
        );
        let (meta, body) = parse_frontmatter(&source, None)?;
        assert!(meta.as_any().get_item("description")?.eq("🦉")?);
        assert!(meta.as_any().get_item("empty")?.eq("")?);
        assert!(meta.as_any().get_item("n")?.eq("7")?);
        assert!(body.eq("β\n")?);
        Ok(())
    })
}

/// Search roots retain pathlib semantics (including case-insensitive equality
/// on Windows). Respect registration order and re-read environment overrides.
#[pyfunction]
fn register_dir(
    path: &Obj<'_>,
    registered: &Bound<'_, PyList>,
    preferred: &Bound<'_, PySet>,
    priority: bool,
) -> PyResult<()> {
    let py = path.py();
    let dir = py.import("pathlib")?.call_method1("Path", (path,))?;
    if priority {
        preferred.add(&dir)?;
    }
    if !registered.contains(&dir)? {
        registered.append(&dir)?;
        logger(py)?.call_method1("info", ("Registered extra skill dir: %s", dir))?;
    }
    Ok(())
}

#[pyfunction]
fn search_dirs<'p>(
    registered: &Obj<'p>,
    configured: &Obj<'p>,
    builtin: &Obj<'p>,
) -> PyResult<Bound<'p, pyo3::types::PyTuple>> {
    let paths = PyList::empty(registered.py());
    for dirs in [registered, configured] {
        for path in dirs.try_iter()? {
            let path = path?;
            if path.call_method0("is_dir")?.is_truthy()? && !paths.contains(&path)? {
                paths.append(path)?;
            }
        }
    }
    if builtin.call_method0("is_dir")?.is_truthy()? {
        paths.append(builtin)?;
    }
    Ok(paths.to_tuple())
}

fn root_candidate<'p>(dir: &Obj<'p>, file: &str) -> PyResult<Option<Obj<'p>>> {
    let path = dir.call_method1("joinpath", (file,))?;
    if !path.call_method0("exists")?.is_truthy()? || !path.getattr("suffix")?.eq(".md")? {
        return Ok(None);
    }
    let name = path.getattr("name")?;
    Ok(
        (!name.eq("README.md")? && !name.call_method1("startswith", ("__",))?.is_truthy()?)
            .then_some(path),
    )
}

/// Qualified lookups select the first match. Bare names retain every
/// distinct category, so ambiguity can be reported by the caller.
#[pyfunction]
fn document_matches<'p>(roots: &Obj<'p>, hidden: &Obj<'p>, name: &str) -> PyResult<Vec<Obj<'p>>> {
    let mut seen = BTreeSet::new();
    let mut matches = Vec::new();
    let (group, stem) = match name.split_once('/') {
        Some((group, stem)) => (Some(group), stem),
        None => (None, name),
    };
    let file = format!("{stem}.md");
    for root in roots.try_iter()? {
        let root = root?;
        if let Some(group) = group {
            let candidate = if group == "root" {
                root_candidate(&root, &file)?
            } else {
                let path = root.call_method1("joinpath", (group, &file))?;
                path.call_method0("exists")?.is_truthy()?.then_some(path)
            };
            if let Some(path) = candidate {
                return Ok(vec![path]);
            }
            continue;
        }
        for dir in sorted(root.call_method0("iterdir")?)?.iter() {
            if !dir.call_method0("is_dir")?.is_truthy()? {
                continue;
            }
            let category = dir.getattr("name")?.extract::<String>()?;
            if category.starts_with("__") || hidden.contains(&category)? || seen.contains(&category)
            {
                continue;
            }
            let path = dir.call_method1("joinpath", (&file,))?;
            if path.call_method0("exists")?.is_truthy()? {
                seen.insert(category);
                matches.push(path);
            }
        }
        if !seen.contains("root") {
            if let Some(path) = root_candidate(&root, &file)? {
                seen.insert("root".to_owned());
                matches.push(path);
            }
        }
    }
    Ok(matches)
}

#[pyfunction]
fn validate_requested(
    requested: &Bound<'_, PyList>,
    limit: Option<i64>,
    index: &Obj<'_>,
) -> PyResult<Option<String>> {
    let count = requested.len();
    if let Some(limit) = limit {
        if count as i64 > limit {
            return Ok(Some(format!("Cannot specify more than {limit} skills per agent; got {count}. Aim for 1-3 related skills per specialist.")));
        }
    }
    if count == 0 {
        return Ok(None);
    }
    validate_names(index.call0()?.cast()?, requested.extract()?)
}

#[test]
fn empty_or_over_limit_requests_skip_indexing() -> PyResult<()> {
    Python::attach(|py| {
        let list = PyList::empty(py);
        assert_eq!(validate_requested(&list, None, &list)?, None);
        list.append("name")?;
        assert!(validate_requested(&list, Some(0), &list)?.is_some());
        Ok(())
    })
}
