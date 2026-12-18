use super::*;
use std::collections::BTreeSet;

#[pyfunction(signature=(console,organizations,workspace))]
pub(super) fn _choose_workspace<'p>(
    console: &Obj<'p>,
    organizations: &Obj<'p>,
    workspace: Option<&str>,
) -> PyResult<Obj<'p>> {
    let py = console.py();
    let items = records(organizations);
    if let Some(w) = workspace {
        let wanted = fold(py, w.trim())?;
        let mut by_name = Vec::new();
        let mut names = Vec::new();
        for org in &items {
            let id = field(org, "id")?;
            if fold(py, &id)? == wanted {
                return Ok(org.clone());
            }
            let name = field(org, "name")?;
            if fold(py, name.trim())? == wanted {
                by_name.push((id, org.clone()));
            }
            names.push(name);
        }
        let quoted = PyString::new(py, w).repr()?;
        return match by_name.as_slice() {
            [(_, org)] => Ok(org.clone()),
            [] => Err(PlatformAuthError::new_err(format!(
                "no workspace matches {quoted}. Your workspaces: {}",
                names.join(", ")
            ))),
            _ => {
                let ids = by_name
                    .iter()
                    .map(|p| p.0.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(PlatformAuthError::new_err(format!(
                    "multiple workspaces are named {quoted}; use an exact workspace ID: {ids}"
                )))
            }
        };
    }
    if items.is_empty() {
        return Err(PlatformAuthError::new_err("no workspaces available"));
    }
    if items.len() == 1 {
        return Ok(items[0].clone());
    }
    if !tty(py, "stdin")? {
        let mut choices = vec![];
        for org in items {
            choices.push(format!("{} ({})", field(&org, "name")?, field(&org, "id")?));
        }
        return Err(PlatformAuthError::new_err(format!("more than one workspace is available; rerun with --workspace NAME_OR_ID. Available workspaces: {}",choices.join(", "))));
    }
    say(console, "")?;
    say(console, "[bold]Select a workspace for the API token:[/]")?;
    for (i, org) in items.iter().enumerate() {
        say(
            console,
            &format!(
                "  [cyan]{}[/]. {} [dim]({})[/]",
                i + 1,
                mark(py, &field(org, "name")?)?,
                mark(py, &field(org, "role")?)?
            ),
        )?;
    }
    loop {
        let answer = input(console, &format!("Workspace [1-{}] (1): ", items.len()))?;
        if answer.is_empty() {
            return Ok(items[0].clone());
        }
        if let Some(i) = index(&answer, items.len()) {
            return Ok(items[i].clone());
        }
        say(console, "[yellow]Enter a number from the list.[/]")?;
    }
}

fn index(value: &str, count: usize) -> Option<usize> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<usize>()
        .ok()?
        .checked_sub(1)
        .filter(|i| *i < count)
}

fn custom(c: &Obj<'_>, allowed: &[Obj<'_>]) -> PyResult<Vec<String>> {
    let py = c.py();
    let mut chosen = BTreeSet::new();
    for item in allowed {
        let name = field(item, "scope")?;
        if !name.is_empty()
            && (get(item, "default")?.is_truthy()? || get(item, "minimum")?.is_truthy()?)
        {
            chosen.insert(name);
        }
    }
    loop {
        say(c, "")?;
        for (i, item) in allowed.iter().enumerate() {
            let name = field(item, "scope")?;
            let tick = if chosen.contains(&name) {
                "[green]x[/]"
            } else {
                " "
            };
            let required = if get(item, "minimum")?.is_truthy()? {
                " [dim](always included)[/]"
            } else {
                ""
            };
            say(
                c,
                &format!(
                    "  [{tick}] [cyan]{:>2}[/]. {}{required}\n         [dim]{}[/]",
                    i + 1,
                    mark(py, &name)?,
                    mark(py, &field(item, "description")?)?
                ),
            )?;
        }
        let answer = input(
            c,
            "Toggle scopes by number (comma separated), or press Enter to confirm: ",
        )?;
        if answer.is_empty() {
            return Ok(chosen.into_iter().collect());
        }
        for part in answer.replace(',', " ").split_whitespace() {
            let Some(i) = index(part, allowed.len()) else {
                let value = PyString::new(py, &mark(py, part)?).repr()?;
                say(
                    c,
                    &format!("[yellow]Ignored {value}: not a number from the list.[/]"),
                )?;
                continue;
            };
            let item = &allowed[i];
            let scope = field(item, "scope")?;
            if get(item, "minimum")?.is_truthy()? {
                say(
                    c,
                    &format!("[yellow]{} is always included.[/]", mark(py, &scope)?),
                )?;
            } else if !chosen.remove(&scope) {
                chosen.insert(scope);
            }
        }
    }
}

#[pyfunction]
pub(super) fn _choose_scopes(
    console: &Obj<'_>,
    catalog: &Obj<'_>,
    role: &str,
) -> PyResult<(&'static str, Option<Vec<String>>)> {
    let rank = |s: &str, default: i32| match s {
        "viewer" => 0,
        "analyst" => 1,
        "admin" => 2,
        _ => default,
    };
    let mut allowed = Vec::new();
    for item in records(catalog) {
        if rank(&field(&item, "min_role")?, 0) <= rank(role, 2) {
            allowed.push(item);
        }
    }
    if allowed.is_empty() {
        return Ok(("recommended", None));
    }
    for line in ["","[bold]Select token scopes:[/]","  [cyan]1[/]. Recommended [dim](scans, findings, schedules, assets, uploads, workspace switching, billing/top-ups; no token creation)[/]","  [cyan]2[/]. Full access [dim](every scope your role allows)[/]","  [cyan]3[/]. Minimal [dim](scan read/write and billing read)[/]","  [cyan]4[/]. Custom [dim](pick individual scopes)[/]"]{say(console,line)?;}
    loop {
        match input(console, "Scopes [1-4] (1): ")?.as_str() {
            "" | "1" => return Ok(("recommended", None)),
            "2" => return Ok(("full", None)),
            "3" => return Ok(("minimal", None)),
            "4" => return Ok(("custom", Some(custom(console, &allowed)?))),
            _ => say(console, "[yellow]Enter a number from 1 to 4.[/]")?,
        }
    }
}

pub(super) fn complete<'p>(
    console: &Obj<'p>,
    url: &str,
    selection: &Obj<'p>,
    scopes: Option<Vec<String>>,
    profile: Option<String>,
    workspace: Option<&str>,
) -> PyResult<Obj<'p>> {
    let py = console.py();
    let orgs = get(selection, "organizations")?;
    let token = field(selection, "selection_token")?;
    if token.is_empty() || records(&orgs).is_empty() {
        return Err(PlatformAuthError::new_err(
            "the server returned an incomplete selection response",
        ));
    }
    let org = _choose_workspace(console, &orgs, workspace)?;
    let (profile, scopes) = if scopes.is_none() && profile.is_none() && tty(py, "stdin")? {
        let (p, s) = _choose_scopes(console, &get(selection, "scopes")?, &field(&org, "role")?)?;
        (Some(p.to_owned()), s)
    } else {
        (profile, scopes)
    };
    let body = kw!(py,"selection_token"=>token,"organization_id"=>get(&org,"id")?);
    if let Some(s) = scopes {
        body.set_item("scopes", s)?;
        body.set_item("scope_profile", "custom")?;
    } else if let Some(p) = profile {
        body.set_item("scope_profile", p)?;
    }
    let result = device::post(py, url, "/complete", Some(&body))?;
    device::object(&result)
}

#[test]
fn rejects_invalid_indices() {
    for bad in ["0", "-1", "+1", "4", "99999999999999999999999999"] {
        assert_eq!(index(bad, 3), None)
    }
    assert_eq!(index("2", 3), Some(1));
}
