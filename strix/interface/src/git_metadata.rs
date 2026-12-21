//! Local Git metadata. Use subprocess for compatibility with callers that
//! inspect CompletedProcess and catch CalledProcessError.
use crate::api::*;
use std::collections::HashSet;

fn git<'p>(repo: &Obj<'p>, args: Vec<String>, check: bool, text_mode: bool) -> PyResult<Obj<'p>> {
    let py = repo.py();
    let mut argv = vec!["git".to_owned(), "-C".to_owned(), text(repo)?];
    argv.extend(args);
    let opts = kw!(py,"capture_output"=>true,"check"=>check,"text"=>text_mode);
    py.import("subprocess")?
        .call_method("run", (argv,), Some(&opts))
}

#[pyfunction(signature=(repo_path,args,check=true))]
fn _run_git_command<'p>(repo_path: &Obj<'p>, args: Vec<String>, check: bool) -> PyResult<Obj<'p>> {
    git(repo_path, args, check, true)
}

#[pyfunction(signature=(repo_path,args,check=true))]
fn _run_git_command_raw<'p>(
    repo_path: &Obj<'p>,
    args: Vec<String>,
    check: bool,
) -> PyResult<Obj<'p>> {
    git(repo_path, args, check, false)
}

fn probe(repo: &Obj<'_>, args: &[&str]) -> PyResult<Option<String>> {
    let r = git(
        repo,
        args.iter().map(|s| s.to_string()).collect(),
        false,
        true,
    )?;
    if !r.getattr("returncode")?.eq(0)? {
        return Ok(None);
    }
    Ok(Some(text(&r.getattr("stdout")?)?.trim().to_owned()))
}

fn any_key(env: &Obj<'_>, keys: &[&str]) -> PyResult<bool> {
    for key in keys {
        if get(env, key)?.is_truthy()? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn _is_ci_environment(env: &Obj<'_>) -> PyResult<bool> {
    any_key(
        env,
        &[
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "JENKINS_URL",
            "BUILDKITE",
            "CIRCLECI",
        ],
    )
}

#[pyfunction]
fn _is_pr_environment(env: &Obj<'_>) -> PyResult<bool> {
    any_key(
        env,
        &[
            "GITHUB_BASE_REF",
            "GITHUB_HEAD_REF",
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
            "GITLAB_MERGE_REQUEST_TARGET_BRANCH_NAME",
            "SYSTEM_PULLREQUEST_TARGETBRANCH",
        ],
    )
}

#[pyfunction]
fn _is_git_repo(repo_path: &Obj<'_>) -> PyResult<bool> {
    Ok(probe(repo_path, &["rev-parse", "--is-inside-work-tree"])?
        .is_some_and(|v| v.eq_ignore_ascii_case("true")))
}

#[pyfunction]
fn _is_repo_shallow(repo_path: &Obj<'_>) -> PyResult<bool> {
    if let Some(value) = probe(repo_path, &["rev-parse", "--is-shallow-repository"])? {
        if let Ok(shallow) = value.to_ascii_lowercase().parse::<bool>() {
            return Ok(shallow);
        }
    }
    let meta = repo_path.call_method1("joinpath", (".git",))?;
    let dir = if meta.call_method0("is_dir")?.is_truthy()? {
        meta
    } else if meta.call_method0("is_file")?.is_truthy()? {
        let py = repo_path.py();
        let content = match meta.call_method("read_text", (), Some(&kw!(py,"encoding"=>"utf-8"))) {
            Err(e) if e.is_instance_of::<PyOSError>(py) => return Ok(false),
            result => text(&result?)?,
        };
        let Some(path) = content.trim().strip_prefix("gitdir:") else {
            return Ok(false);
        };
        repo_path
            .call_method1("joinpath", (path.trim(),))?
            .call_method0("resolve")?
    } else {
        return Ok(false);
    };
    dir.call_method1("joinpath", ("shallow",))?
        .call_method0("exists")?
        .is_truthy()
}

#[pyfunction]
fn _git_ref_exists(repo_path: &Obj<'_>, r#ref: &str) -> PyResult<bool> {
    Ok(probe(repo_path, &["rev-parse", "--verify", "--quiet", r#ref])?.is_some())
}

#[pyfunction]
fn _resolve_origin_head_ref(repo_path: &Obj<'_>) -> PyResult<Option<String>> {
    Ok(probe(
        repo_path,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
    )?
    .filter(|s| !s.is_empty()))
}

#[pyfunction(signature=(r#ref))]
fn _extract_branch_name(r#ref: Option<&str>) -> Option<&str> {
    r#ref
        .map(str::trim)
        .filter(|v| !v.is_empty())?
        .rsplit('/')
        .next()
}

#[pyfunction]
fn _get_current_branch_name(repo_path: &Obj<'_>) -> PyResult<Option<String>> {
    Ok(probe(repo_path, &["rev-parse", "--abbrev-ref", "HEAD"])?
        .filter(|s| !s.is_empty() && s != "HEAD"))
}

#[pyfunction]
fn _extract_github_base_sha(env: &Obj<'_>) -> PyResult<Option<String>> {
    let py = env.py();
    let path = field(env, "GITHUB_EVENT_PATH")?;
    if path.trim().is_empty() {
        return Ok(None);
    }
    let json = py.import("json")?;
    let file = py.import("pathlib")?.call_method1("Path", (path.trim(),))?;
    if !file.call_method0("exists")?.is_truthy()? {
        return Ok(None);
    }
    let raw = file.call_method("read_text", (), Some(&kw!(py,"encoding"=>"utf-8")));
    let mut item = match raw.and_then(|s| json.call_method1("loads", (s,))) {
        Err(e)
            if e.is_instance_of::<PyOSError>(py)
                || e.is_instance(py, &json.getattr("JSONDecodeError")?) =>
        {
            return Ok(None)
        }
        result => result?,
    };
    for key in ["pull_request", "base", "sha"] {
        if !item.is_instance_of::<PyDict>() {
            return Ok(None);
        }
        item = get(&item, key)?;
    }
    Ok(item
        .extract::<String>()
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

fn conventional_branch(repo: &Obj<'_>) -> PyResult<Option<&'static str>> {
    for name in ["main", "master"] {
        if _git_ref_exists(repo, &format!("refs/remotes/origin/{name}"))? {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

#[pyfunction]
fn _resolve_default_branch_name(repo_path: &Obj<'_>, env: &Obj<'_>) -> PyResult<Option<String>> {
    let base = field(env, "GITHUB_BASE_REF")?;
    if !base.trim().is_empty() {
        return Ok(Some(base.trim().to_owned()));
    }
    let head = _resolve_origin_head_ref(repo_path)?;
    if let Some(name) = _extract_branch_name(head.as_deref()).filter(|s| !s.is_empty()) {
        return Ok(Some(name.to_owned()));
    }
    Ok(conventional_branch(repo_path)?.map(str::to_owned))
}

#[pyfunction(signature=(repo_path,diff_base,env))]
fn _resolve_base_ref(
    repo_path: &Obj<'_>,
    diff_base: Option<&str>,
    env: &Obj<'_>,
) -> PyResult<String> {
    if let Some(base) = diff_base.map(str::trim).filter(|v| !v.is_empty()) {
        return Ok(base.to_owned());
    }
    let branch = field(env, "GITHUB_BASE_REF")?;
    if !branch.trim().is_empty() {
        let candidate = format!("refs/remotes/origin/{}", branch.trim());
        if _git_ref_exists(repo_path, &candidate)? {
            return Ok(candidate);
        }
    }
    if let Some(sha) = _extract_github_base_sha(env)? {
        if _git_ref_exists(repo_path, &sha)? {
            return Ok(sha);
        }
    }
    if let Some(head) = _resolve_origin_head_ref(repo_path)? {
        if _git_ref_exists(repo_path, &head)? {
            return Ok(head);
        }
    }
    if let Some(name) = conventional_branch(repo_path)? {
        return Ok(format!("refs/remotes/origin/{name}"));
    }
    Err(PyValueError::new_err(concat!(
        "Unable to resolve a base ref for diff-scope. Pass --diff-base explicitly ",
        "(for example: --diff-base origin/main)."
    )))
}

#[derive(Debug, PartialEq)]
struct Change<'a> {
    status: char,
    path: &'a str,
    old: Option<&'a str>,
    similarity: Option<u32>,
}

fn changes(input: &str) -> Vec<Change<'_>> {
    let mut tokens = input.split('\0').filter(|s| !s.is_empty());
    let mut result = Vec::new();
    while let (Some(code), Some(first)) = (tokens.next(), tokens.next()) {
        let Some(status) = code.chars().next() else {
            continue;
        };
        let digits = &code[status.len_utf8()..];
        let similarity = digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse().ok())
            .flatten();
        let mut path = first;
        let mut old = None;
        if matches!(status, 'R' | 'C') {
            if let Some(second) = tokens.next() {
                old = Some(first);
                path = second;
            }
        }
        result.push(Change {
            status,
            path,
            old,
            similarity,
        });
    }
    result
}

#[pyfunction]
fn _parse_name_status_z<'p>(py: Python<'p>, raw_output: &[u8]) -> PyResult<Bound<'p, PyList>> {
    let entries = PyList::empty(py);
    let class = py.import("strix.interface.utils")?.getattr("DiffEntry")?;
    for item in changes(&String::from_utf8_lossy(raw_output)) {
        entries.append(class.call1((
            item.status.to_string(),
            item.path,
            item.old,
            item.similarity,
        ))?)?;
    }
    Ok(entries)
}

#[pyfunction]
fn _classify_diff_entries<'p>(entries: &Obj<'p>) -> PyResult<Map<'p>> {
    let py = entries.py();
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    let renamed = PyList::empty(py);
    let mut current = Vec::new();
    let mut seen = HashSet::new();
    let mut seen_modified = HashSet::new();
    for entry in entries.try_iter()? {
        let entry = entry?;
        let path = text(&entry.getattr("path")?)?;
        if path.is_empty() {
            continue;
        }
        let changed = match text(&entry.getattr("status")?)?.as_str() {
            "D" => {
                deleted.push(path);
                continue;
            }
            "A" => {
                added.push(path.clone());
                false
            }
            "R" => {
                let similarity = entry.getattr("similarity")?;
                renamed.append(kw!(py,"old_path"=>entry.getattr("old_path")?,"new_path"=>&path,"similarity"=>&similarity))?;
                similarity.is_none() || similarity.lt(100)?
            }
            _ => true,
        };
        if changed && seen_modified.insert(path.clone()) {
            modified.push(path.clone());
        }
        if seen.insert(path.clone()) {
            current.push(path);
        }
    }
    Ok(
        kw!(py,"added_files"=>added,"modified_files"=>modified,"deleted_files"=>deleted,
        "renamed_files"=>renamed,"analyzable_files"=>current),
    )
}

pub(super) fn register(parent: &Module<'_>) -> PyResult<()> {
    let py = parent.py();
    let name = "strix.interface.git_metadata";
    let m = PyModule::new(py, name)?;
    crate::diff_records::register(&m)?;
    crate::diff_scope::register(&m)?;
    let module = &m;
    let registered: PyResult<()> = export!(
        module,
        _run_git_command,
        _run_git_command_raw,
        _is_ci_environment,
        _is_pr_environment,
        _is_git_repo,
        _is_repo_shallow,
        _git_ref_exists,
        _resolve_origin_head_ref,
        _extract_branch_name,
        _extract_github_base_sha,
        _resolve_default_branch_name,
        _resolve_base_ref,
        _get_current_branch_name,
        _parse_name_status_z,
        _classify_diff_entries
    );
    registered?;
    py.import("sys")?.getattr("modules")?.set_item(name, &m)?;
    parent.add("git_metadata", m)
}

#[test]
fn parses_names_as_nul_delimited_fields() {
    let items = changes("R091\0before\0a\tb\0C100\0a\tb\0a\nb\0D\0old\0M\0");
    assert_eq!(items.len(), 3);
    assert_eq!(
        items[0],
        Change {
            status: 'R',
            path: "a\tb",
            old: Some("before"),
            similarity: Some(91)
        }
    );
    assert_eq!(items[1].path, "a\nb");
    assert_eq!(items[2].old, None);
    assert_eq!(changes("R\0partial")[0].path, "partial");
}
