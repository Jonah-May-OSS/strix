use super::*;

fn slot<'a>(v: &Obj<'a>, slots: &mut Vec<List<'a>>, filter: bool) -> Option<(usize, usize)> {
    let rows = v.cast::<PyList>().ok()?;
    let rows = if filter {
        let selected = PyList::empty(v.py());
        for row in rows.iter().filter(record) {
            selected.append(row).ok()?;
        }
        selected
    } else if rows.iter().all(|r| record(&r)) {
        rows.clone()
    } else {
        return None;
    };
    let id = (slots.len(), rows.len());
    slots.push(rows);
    Some(id)
}

fn describe<'a>(
    v: &Obj<'a>,
    view: &str,
    depth: usize,
    slots: &mut Vec<List<'a>>,
) -> PyResult<Map<'a>> {
    let py = v.py();
    let Ok(data) = v.cast::<PyDict>() else {
        return Ok(kwargs!(py,"direct"=>slot(v,slots,false),"string"=>string(v)));
    };
    let fields = PyList::empty(py);
    let children = PyList::empty(py);
    let objects = PyList::empty(py);
    for (name, child) in data {
        let key = name.extract::<String>()?;
        let merge = view == "GET /integrations"
            && matches!(key.as_str(), "integrations" | "merge_accounts");
        fields.append((&name, slot(&child, slots, merge)))?;
        if record(&child) {
            objects.append(&name)?;
            if depth < 24
                && (matches!(key.as_str(), "data" | "result")
                    || view == "GET /analytics/scan-frequency")
            {
                children.append((name, describe(&child, view, depth + 1, slots)?))?;
            }
        }
    }
    let pages = PyList::empty(py);
    for k in ["meta", "pagination"] {
        let page = get(v, k)?;
        if record(&page) {
            let info = PyDict::new(py);
            for key in [
                "total",
                "total_items",
                "page",
                "total_pages",
                "has_next",
                "offset",
                "limit",
            ] {
                let n = get(&page, key)?;
                if n.is_instance_of::<PyInt>() {
                    info.set_item(key, n)?;
                }
            }
            pages.append(info)?;
        }
    }
    Ok(
        kwargs!(py,"object"=>true,"objects"=>objects,"fields"=>fields,"children"=>children,"pages"=>pages),
    )
}

fn metadata<'a>(data: &Obj<'a>, view: &str) -> PyResult<Map<'a>> {
    let py = data.py();
    let meta = PyDict::new(py);
    let keys: &[&str] = match view {
        "GET /scans/{scanId}/trace" => &["scan_id", "has_more", "cursor", "note"],
        "GET /scans/{scanId}/retests" => &["total", "completed", "running"],
        "GET /pr-reviews" => &["counts"],
        "GET /pr-reviews/findings" => &["stats"],
        "GET /domains/{domainId}/test-users/{userId}/inbox" => &["address"],
        "GET /knowledge/repos/{repo}/entries" => {
            let profile = get(data, "profile")?;
            if record(&profile) {
                let title = get(&profile, "title")?;
                if string(&title) && title.is_truthy()? {
                    meta.set_item("profile", title)?;
                } else {
                    meta.set_item("profile", "present")?;
                }
            }
            let policies = get(data, "policies")?;
            if list(&policies) {
                meta.set_item("policies", policies.len()?)?;
            }
            &[]
        }
        _ => &[],
    };
    for &key in keys {
        let val = get(data, key)?;
        if matches!(key, "counts" | "stats") && record(&val) {
            let nums = PyDict::new(py);
            for (k, n) in val.cast::<PyDict>()? {
                if n.is_exact_instance_of::<PyInt>() {
                    nums.set_item(k, n)?;
                }
            }
            meta.set_item(key, nums)?;
        } else if string(&val) || val.is_instance_of::<PyInt>() {
            meta.set_item(key, val)?;
        }
    }
    Ok(meta)
}

#[pyfunction(signature=(data,view))]
pub(super) fn _presentation<'a>(
    data: &Obj<'a>,
    view: Option<&str>,
) -> PyResult<(Obj<'a>, Option<List<'a>>)> {
    let py = data.py();
    let view = view.unwrap_or_default();
    let mut slots = Vec::new();
    let plan = policy(
        "presentation",
        kwargs!(py,"view"=>view,"data"=>describe(data,view,0,&mut slots)?,"meta"=>metadata(data,view)?),
    )?;
    let lookup = |i: usize| {
        slots
            .get(i)
            .cloned()
            .ok_or_else(|| PyValueError::new_err("Invalid display slot"))
    };
    let merge = plan.get_item("merge")?;
    let selected = if merge.is_truthy()? {
        let rows = PyList::empty(py);
        for id in merge.try_iter()? {
            rows.call_method1("extend", (lookup(id?.extract()?)?,))?;
        }
        Some(rows)
    } else {
        plan.get_item("slot")?
            .extract::<Option<usize>>()?
            .map(lookup)
            .transpose()?
    };
    Ok((plan, selected))
}

fn project<'a>(v: &Obj<'a>, rule: &Obj<'a>) -> PyResult<Obj<'a>> {
    let py = v.py();
    if v.is_none() {
        return Ok(v.clone());
    }
    if string(rule) {
        return Ok(match rule.extract::<String>()?.as_str() {
            "shape" => {
                let size = if nested(v) || string(v) {
                    v.len()?
                } else {
                    v.str()?.len()?
                };
                (v.get_type().name()?, size).into_pyobject(py)?.into_any()
            }
            "length" => if list(v) { v.len()? } else { 0 }
                .into_pyobject(py)?
                .into_any(),
            "present" => (string(v) && v.call_method0("strip")?.is_truthy()?)
                .into_pyobject(py)?
                .to_owned()
                .into_any(),
            _ => return Err(PyValueError::new_err("Unknown display rule")),
        });
    }
    if record(rule) && record(v) {
        let obj = PyDict::new(py);
        for (k, r) in rule.cast::<PyDict>()? {
            if v.contains(&k)? {
                obj.set_item(&k, project(&v.get_item(&k)?, &r)?)?;
            }
        }
        return Ok(obj.into_any());
    }
    if list(rule) && list(v) {
        let out = PyList::empty(py);
        for child in v.try_iter()? {
            out.append(project(&child?, &rule.get_item(0)?)?)?;
        }
        return Ok(out.into_any());
    }
    if ((rule.is_instance_of::<PyBool>() && rule.is_truthy()?)
        || (record(rule) && string(v) && rule.contains("type")?))
        && (string(v) || v.is_instance_of::<PyInt>() || v.is_instance_of::<PyFloat>())
    {
        return Ok(v.clone());
    }
    Ok(py.None().into_bound(py))
}

pub(super) fn report_rows<'a>(plan: &Obj<'a>, rows: List<'a>) -> PyResult<List<'a>> {
    let kind = get(plan, "kind")?;
    if rows.is_empty() || !kind.is_truthy()? {
        return Ok(rows);
    }
    let py = rows.py();
    let schema = plan.get_item("projection")?;
    let projected = PyList::empty(py);
    for row in rows.iter() {
        projected.append(project(&row, &schema)?)?;
    }
    let patches = policy("cloud_rows", kwargs!(py,"view"=>kind,"records"=>projected))?;
    if get(plan, "replace")?.is_truthy()? {
        return Ok(patches.cast_into()?);
    }
    if patches.len()? != rows.len() {
        return Err(PyValueError::new_err("Bad row count"));
    }
    let out = PyList::empty(py);
    for (i, row) in rows.iter().enumerate() {
        out.append(row.call_method1("__or__", (patches.get_item(i)?,))?)?;
    }
    Ok(out)
}

// Account identifiers and the original values remain in the host.
pub(super) fn account_rows<'a>(rows: List<'a>, checks: &Obj<'a>) -> PyResult<List<'a>> {
    let py = rows.py();
    let ids = PyDict::new(py);
    let identity = |key: Obj<'a>| -> PyResult<Option<usize>> {
        if key.is_none() {
            return Ok(None);
        }
        ids.call_method1("setdefault", (key.str()?, ids.len()))?
            .extract()
    };
    let values = PyList::empty(py);
    let save = |v: Obj<'a>| -> PyResult<Option<usize>> {
        if string(&v) {
            let s = v.call_method0("strip")?;
            if s.is_truthy()? {
                values.append(s)?;
                return Ok(Some(values.len() - 1));
            }
        }
        Ok(None)
    };
    let users = PyList::empty(py);
    for row in rows.iter() {
        let method = get(&row, "mfa_method")?
            .extract::<String>()
            .ok()
            .filter(|s| matches!(s.as_str(), "email_otp" | "magic_link" | "totp"));
        users.append(kwargs!(py,"id"=>identity(get(&row,"id")?)?,"password"=>get(&row,"has_password")?.is_truthy()?,"totp"=>get(&row,"has_totp_secret")?.is_truthy()?,"method"=>method,"email"=>save(get(&row,"mfa_email")?)?))?;
    }
    let statuses = PyList::empty(py);
    let status = |key: Obj<'a>, check: Obj<'a>| -> PyResult<()> {
        if record(&check) {
            statuses.append(kwargs!(py,"id"=>identity(key)?,"status"=>save(get(&check,"status")?)?,"failure"=>save(get(&check,"failure_code")?)?))?;
        }
        Ok(())
    };
    if let Ok(map) = checks.cast::<PyDict>() {
        for (k, c) in map {
            status(k, c)?;
        }
    }
    if let Ok(seq) = checks.cast::<PyList>() {
        for c in seq.iter() {
            status(get(&c, "test_user_id")?, c)?;
        }
    }
    let patches = policy(
        "account_rows",
        kwargs!(py,"users"=>users,"checks"=>statuses),
    )?;
    if patches.len()? != rows.len() {
        return Err(PyValueError::new_err("Bad account count"));
    }
    let out = PyList::empty(py);
    for (i, row) in rows.iter().enumerate() {
        let copy = row.cast::<PyDict>()?.copy()?;
        for (key, parts) in patches.get_item(i)?.cast::<PyDict>()? {
            let text = PyList::empty(py);
            for part in parts.try_iter()? {
                let part = part?;
                text.append(if part.is_instance_of::<PyInt>() {
                    values.get_item(part.extract()?)?
                } else {
                    part
                })?;
            }
            copy.set_item(key, PyString::new(py, "").call_method1("join", (text,))?)?;
        }
        out.append(copy)?;
    }
    Ok(out)
}
