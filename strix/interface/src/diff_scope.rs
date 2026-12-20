//! Local pull request metadata. Keep the complete lists for saved reports,
//! limiting just the text shown in a review.
use crate::api::*;
use std::fmt::Write;

fn utils(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.utils")
}

fn section(out: &mut String, scope: &Obj<'_>, key: &str, label: &str) -> PyResult<()> {
    let all = scope.getattr(key)?;
    let (files, truncated) = crate::diff_records::_truncate_file_list(&all, 120)?;
    scope
        .getattr("truncated_sections")?
        .set_item(key, truncated)?;
    if files.is_empty()? {
        if key == "analyzable_files" {
            out.push_str("Primary Focus: No analyzable changed files detected.\n");
        }
        return Ok(());
    }
    writeln!(out, "{label}").unwrap();
    for path in files.try_iter()? {
        writeln!(out, "- {}", path?).unwrap();
    }
    if truncated {
        writeln!(out, "- ... ({} more files)", all.len()? - files.len()?).unwrap();
    }
    Ok(())
}

#[pyfunction]
fn build_diff_scope_instruction(scopes: &Obj<'_>) -> PyResult<String> {
    let mut out = String::from(concat!(
        "The user is requesting a review of a Pull Request.\n",
        "Instruction: Direct your analysis primarily at the changes in the listed files. ",
        "You may reference other files in the repository for context (imports, definitions, ",
        "usage), but report findings only if they relate to the listed changes.\n",
        "For Added files, review the entire file content.\n",
        "For Modified files, focus primarily on the changed areas.\n"
    ));
    for item in scopes.try_iter()? {
        let scope = item?;
        let mut name = scope.getattr("workspace_subdir")?;
        if !name.is_truthy()? {
            name = scopes
                .py()
                .import("pathlib")?
                .call_method1("Path", (scope.getattr("source_path")?,))?
                .getattr("name")?;
        }
        let name = if name.is_truthy()? {
            text(&name)?
        } else {
            "repository".into()
        };
        writeln!(
            out,
            "\nRepository Scope: {name}\nBase reference: {}\nMerge base: {}",
            scope.getattr("base_ref")?,
            scope.getattr("merge_base")?
        )
        .unwrap();
        section(
            &mut out,
            &scope,
            "analyzable_files",
            "Primary Focus (changed files to analyze):",
        )?;
        section(
            &mut out,
            &scope,
            "added_files",
            "Added files (review entire file):",
        )?;
        section(
            &mut out,
            &scope,
            "modified_files",
            "Modified files (focus on changes):",
        )?;
        let renames = scope.getattr("renamed_files")?;
        if renames.is_truthy()? {
            out.push_str("Renamed files:\n");
            for entry in renames.try_iter()? {
                let row = entry?;
                let path = |key| -> PyResult<String> {
                    let v = get(&row, key)?;
                    if v.is_truthy()? {
                        text(&v)
                    } else {
                        Ok("unknown".into())
                    }
                };
                write!(out, "- {} -> {}", path("old_path")?, path("new_path")?).unwrap();
                let similarity = get(&row, "similarity")?;
                if similarity.is_instance_of::<pyo3::types::PyInt>() {
                    write!(out, " (similarity {similarity}%)").unwrap();
                }
                out.push('\n');
            }
        }
        section(
            &mut out,
            &scope,
            "deleted_files",
            "Note: These files were deleted (context only, not analyzable):",
        )?;
    }
    out.truncate(out.trim_end().len());
    Ok(out)
}

#[pyfunction]
fn _should_activate_auto_scope(
    local_sources: &Obj<'_>,
    non_interactive: bool,
    env: &Obj<'_>,
) -> PyResult<bool> {
    if !non_interactive || !local_sources.is_truthy()? {
        return Ok(false);
    }
    let m = utils(env.py())?;
    if !m.call_method1("_is_ci_environment", (env,))?.is_truthy()? {
        return Ok(false);
    }
    if m.call_method1("_is_pr_environment", (env,))?.is_truthy()? {
        return Ok(true);
    }
    for item in local_sources.try_iter()? {
        let path = get(&item?, "source_path")?;
        if !path.is_truthy()? {
            continue;
        }
        let repo = m.call_method1("Path", (path,))?;
        if !m.call_method1("_is_git_repo", (&repo,))?.is_truthy()? {
            continue;
        }
        let current = m.call_method1("_get_current_branch_name", (&repo,))?;
        let default = m.call_method1("_resolve_default_branch_name", (repo, env))?;
        if current.is_truthy()? && default.is_truthy()? && current.ne(default)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn _resolve_repo_diff_scope<'p>(
    source: &Obj<'p>,
    diff_base: &Obj<'p>,
    env: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let py = source.py();
    let m = utils(py)?;
    let path = source.call_method1("get", ("source_path", ""))?;
    let repo = m.call_method1("Path", (&path,))?;
    if !m.call_method1("_is_git_repo", (&repo,))?.is_truthy()? {
        return Err(PyValueError::new_err(format!(
            "Source is not a git repository: {path}"
        )));
    }
    if m.call_method1("_is_repo_shallow", (&repo,))?.is_truthy()? {
        return Err(PyValueError::new_err("Strix requires full git history for diff-scope. Please set fetch-depth: 0 in your CI config."));
    }
    let base = m
        .call_method1("_resolve_base_ref", (&repo, diff_base, env))?
        .extract::<String>()?;
    let opts = kw!(py,"check"=>false);
    let merged = m.call_method(
        "_run_git_command",
        (&repo, vec!["merge-base", &base, "HEAD"]),
        Some(&opts),
    )?;
    let success = merged.getattr("returncode")?.eq(0)?;
    let merge = if success {
        text(&merged.getattr("stdout")?.call_method0("strip")?)?
    } else {
        String::new()
    };
    if merge.is_empty() {
        let reason = if success {
            String::new()
        } else {
            text(&merged.getattr("stderr")?.call_method0("strip")?)?
        };
        let reason = if reason.is_empty() {
            "Ensure the base branch history is fetched and reachable."
        } else {
            &reason
        };
        return Err(PyValueError::new_err(format!(
            "Unable to compute merge-base against '{base}' for '{path}'. {reason}"
        )));
    }
    let range = format!("{merge}...HEAD");
    let command = vec![
        "diff",
        "--name-status",
        "-z",
        "--find-renames",
        "--find-copies",
        &range,
    ];
    let diff = m.call_method("_run_git_command_raw", (repo, command), Some(&opts))?;
    if !diff.getattr("returncode")?.eq(0)? {
        let reason = text(
            &diff
                .getattr("stderr")?
                .call_method1("decode", ("utf-8", "replace"))?
                .call_method0("strip")?,
        )?;
        let reason = if reason.is_empty() {
            "Ensure the repository has enough history for diff-scope."
        } else {
            &reason
        };
        return Err(PyValueError::new_err(format!(
            "Unable to resolve changed files for '{path}'. {reason}"
        )));
    }
    let entries = m.call_method1("_parse_name_status_z", (diff.getattr("stdout")?,))?;
    let files = m.call_method1("_classify_diff_entries", (entries,))?;
    let args = kw!(py,"source_path"=>path,"workspace_subdir"=>get(source,"workspace_subdir")?,"base_ref"=>base,"merge_base"=>merge);
    for key in crate::diff_records::FILES {
        args.set_item(key, files.get_item(key)?)?;
    }
    m.call_method("RepoDiffScope", (), Some(&args))
}

#[pyfunction(signature=(local_sources,scope_mode,diff_base,non_interactive,env=None))]
fn resolve_diff_scope_context<'p>(
    local_sources: &Obj<'p>,
    scope_mode: &str,
    diff_base: &Obj<'p>,
    non_interactive: bool,
    env: Option<&Obj<'p>>,
) -> PyResult<Obj<'p>> {
    let py = local_sources.py();
    if !matches!(scope_mode, "auto" | "full" | "diff") {
        return Err(PyValueError::new_err(format!(
            "Unsupported scope mode: {scope_mode}"
        )));
    }
    let m = utils(py)?;
    let env = match env {
        Some(v) => v.clone(),
        None => py.import("os")?.getattr("environ")?,
    };
    let env = py.get_type::<PyDict>().call1((env,))?;
    let auto = scope_mode == "auto";
    let enabled = scope_mode == "diff"
        || (auto
            && m.call_method1(
                "_should_activate_auto_scope",
                (local_sources, non_interactive, &env),
            )?
            .is_truthy()?);
    let repos = PyList::empty(py);
    let non_git = PyList::empty(py);
    let skipped = PyList::empty(py);
    if enabled {
        if !local_sources.is_truthy()? {
            return Err(PyValueError::new_err(
                "Diff-scope is active, but no local repository targets were provided.",
            ));
        }
        for item in local_sources.try_iter()? {
            let source = item?;
            let path = get(&source, "source_path")?;
            if !path.is_truthy()? {
                continue;
            }
            let repo = m.call_method1("Path", (&path,))?;
            if !m.call_method1("_is_git_repo", (repo,))?.is_truthy()? {
                non_git.append(path)?;
                continue;
            }
            match m.call_method1("_resolve_repo_diff_scope", (source, diff_base, &env)) {
                Ok(scope) => repos.append(scope)?,
                Err(err) if auto && err.is_instance_of::<PyValueError>(py) => {
                    skipped.append(format!("{path} (diff-scope skipped: {})", err.value(py)))?;
                }
                Err(err) => return Err(err),
            }
        }
        if repos.is_empty() && !auto {
            return Err(PyValueError::new_err(concat!(
                "Diff-scope is active, but no Git repositories were found. ",
                "Use --scope-mode full to disable diff-scope for this run."
            )));
        }
    }
    let active = !repos.is_empty();
    let metadata = kw!(py,"active"=>active,"mode"=>scope_mode);
    let options = kw!(py,"active"=>active,"mode"=>scope_mode,"metadata"=>&metadata);
    if active {
        // Formatting records which sections were truncated before serialization.
        let block = m.call_method1("build_diff_scope_instruction", (&repos,))?;
        options.set_item("instruction_block", block)?;
        let rows = PyList::empty(py);
        let mut changed = 0;
        let mut deleted = 0;
        for repo in repos.iter() {
            rows.append(repo.call_method0("to_metadata")?)?;
            changed += repo.getattr("analyzable_files")?.len()?;
            deleted += repo.getattr("deleted_files")?.len()?;
        }
        metadata.set_item("repos", rows)?;
        metadata.set_item("total_repositories", repos.len())?;
        metadata.set_item("total_analyzable_files", changed)?;
        metadata.set_item("total_deleted_files", deleted)?;
    }
    if !non_git.is_empty() {
        metadata.set_item("skipped_non_git_sources", non_git)?;
    }
    if !skipped.is_empty() {
        metadata.set_item("skipped_diff_scope_sources", skipped)?;
    }
    m.call_method("DiffScopeResult", (), Some(&options))
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        build_diff_scope_instruction,
        _should_activate_auto_scope,
        _resolve_repo_diff_scope,
        resolve_diff_scope_context
    )
}

#[test]
fn sections_truncate_independently_without_losing_report_rows() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "records")?;
        crate::diff_records::register(&m)?;
        let files = PyList::new(py, (0..123).map(|n| format!("item-{n}")))?;
        let empty = PyList::empty(py);
        let renames = PyList::new(
            py,
            [kw!(py,"old_path"=>"old","new_path"=>"new","similarity"=>98)],
        )?;
        let repo = m.call_method1(
            "RepoDiffScope",
            (
                "src", "demo", "main", "ref", &files, &empty, &renames, &empty, &files,
            ),
        )?;
        let result = build_diff_scope_instruction(PyList::new(py, [&repo])?.as_any())?;
        assert_eq!(result.matches("(3 more files)").count(), 2);
        assert!(result.contains("item-119\n") && !result.contains("item-120"));
        assert!(result.ends_with("old -> new (similarity 98%)"));
        let metadata = repo.call_method0("to_metadata")?;
        assert!(metadata.get_item("added_files_count")?.eq(123)?);
        let flags = metadata.get_item("truncated_sections")?;
        assert!(flags.get_item("added_files")?.is_truthy()?);
        assert!(!flags.get_item("deleted_files")?.is_truthy()?);
        Ok(())
    })
}
