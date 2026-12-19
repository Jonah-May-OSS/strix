use super::*;

pub(super) fn cell(value: &Obj<'_>, width: usize) -> PyResult<String> {
    if value.is_none() {
        return Ok(String::new());
    }
    if value.is_instance_of::<PyBool>() {
        return Ok(if value.is_truthy()? { "yes" } else { "no" }.into());
    }
    let py = value.py();
    let text = if list(value) && !value.cast::<PyList>()?.iter().any(|x| nested(&x)) {
        let items = PyList::empty(py);
        for item in value.try_iter()? {
            items.append(item?.str()?)?;
        }
        literal(&PyString::new(py, ", ").call_method1("join", (items,))?)?
    } else if nested(value) {
        format!("{} item(s)", value.len()?)
    } else {
        literal(value)?
    };
    if text.chars().count() > width {
        return Ok(text
            .chars()
            .take(width.saturating_sub(1))
            .chain(['…'])
            .collect());
    }
    Ok(text)
}

impl Display<'_> {
    pub(super) fn sections(&self, data: &Obj<'_>, plan: &Obj<'_>) -> PyResult<()> {
        let py = data.py();
        let groups = PyList::empty(py);
        let flags = PyList::empty(py);
        let credentials = plan.get_item("special")?.eq("credentials")?;
        let sections = plan.get_item("sections")?;
        for section in sections.try_iter()? {
            let section = section?;
            let value = get(data, &section.get_item("key")?.extract::<String>()?)?;
            let rows = PyList::empty(py);
            if get(&section, "single")?.is_truthy()? {
                if record(&value) {
                    rows.append(value)?;
                }
            } else if list(&value) && value.cast::<PyList>()?.iter().all(|r| record(&r)) {
                rows.call_method1("extend", (value,))?;
            }
            if credentials {
                for row in rows.iter() {
                    flags.append((
                        get(&row, "has_password")?.is_truthy()?,
                        get(&row, "has_totp_secret")?.is_truthy()?,
                    ))?;
                }
            }
            groups.append(rows)?;
        }
        let badges = if credentials {
            Some(policy("account_badges", kwargs!(py,"rows"=>flags))?)
        } else {
            None
        };
        let mut index = 0usize;
        for (i, section) in sections.try_iter()?.enumerate() {
            let section = section?;
            self.print(&section.get_item("title")?.extract::<String>()?, "bold")?;
            let rows = groups.get_item(i)?.cast_into::<PyList>()?;
            if let Some(labels) = &badges {
                for j in 0..rows.len() {
                    rows.set_item(
                        j,
                        rows.get_item(j)?
                            .call_method1("__or__", (labels.get_item(index)?,))?,
                    )?;
                    index += 1;
                }
            }
            self.table(
                &report_rows(&section, rows)?,
                &section
                    .get_item("view")?
                    .extract::<Option<String>>()?
                    .unwrap_or_default(),
                false,
                vec![],
                &get(&section, "hint")?
                    .extract::<Option<String>>()?
                    .unwrap_or_default(),
                false,
            )?;
        }
        self.print(&plan.get_item("footer")?.extract::<String>()?, "dim")
    }

    pub(super) fn frequency(&self, rows: &List<'_>, keys: &Obj<'_>) -> PyResult<()> {
        let py = rows.py();
        let keys = keys.extract::<Vec<String>>()?;
        let mut active = Vec::new();
        for row in rows.iter() {
            let mut positive = false;
            for key in &keys {
                let n = get(&row, key)?;
                if !n.is_instance_of::<PyBool>()
                    && (n.is_instance_of::<PyInt>() || n.is_instance_of::<PyFloat>())
                    && n.gt(0)?
                {
                    positive = true;
                    break;
                }
            }
            active.push(positive);
        }
        let series = policy("frequency", kwargs!(py,"active"=>active))?;
        let selected = PyList::empty(py);
        for index in series.get_item("indexes")?.extract::<Vec<usize>>()? {
            selected.append(rows.get_item(index)?)?;
        }
        self.table(
            &selected,
            "GET /analytics/scan-frequency",
            false,
            vec![],
            "",
            true,
        )?;
        if series.get_item("footer")?.is_truthy()? {
            self.print(&series.get_item("footer")?.extract::<String>()?, "dim")?;
        }
        Ok(())
    }

    pub(super) fn table(
        &self,
        rows: &List<'_>,
        view: &str,
        numbered: bool,
        omit: Vec<String>,
        hint: &str,
        json_hint: bool,
    ) -> PyResult<()> {
        let py = rows.py();
        if rows.is_empty() {
            self.0.call_method1("print", ("[dim]No items.[/]",))?;
        } else {
            let shape = PyList::empty(py);
            for row in rows.iter() {
                let fields = PyList::empty(py);
                for (k, v) in row.cast::<PyDict>()? {
                    let present = !v.is_none() && (!(nested(&v) || string(&v)) || v.is_truthy()?);
                    fields.append((
                        k,
                        present,
                        !nested(&v),
                        if string(&v) { v.len()? } else { 0 },
                    ))?;
                }
                shape.append(fields)?;
            }
            let data = kwargs!(py,"view"=>view,"omit"=>omit,"rows"=>shape,"width"=>self.0.getattr("width")?,"numbered"=>numbered,"json_hint"=>json_hint);
            let plan = policy("table", kwargs!(py,"data"=>data))?;
            self.draw(rows, &plan, numbered)?;
            self.print(&plan.get_item("footer")?.extract::<String>()?, "dim")?;
        }
        if !hint.is_empty() {
            self.0
                .call_method1("print", (format!("[dim]{}[/]", markup(py, hint)?),))?;
        }
        Ok(())
    }

    fn draw(&self, rows: &List<'_>, plan: &Obj<'_>, numbered: bool) -> PyResult<()> {
        let py = rows.py();
        let columns = plan.get_item("columns")?.extract::<Vec<String>>()?;
        let width = plan.get_item("cell")?.extract::<usize>()?;
        let labels = plan.get_item("labels")?;
        let label = |key: &str| escape(py, &labels.get_item(key)?.extract::<String>()?);
        if plan.get_item("cards")?.is_truthy()? {
            let continuation = plan.get_item("continuation")?.extract::<String>()?;
            for (i, row) in rows.iter().enumerate() {
                let prefix = if plan.get_item("numbered")?.is_truthy()? {
                    format!("[cyan]{}.[/] ", i + 1)
                } else {
                    "[cyan]•[/] ".into()
                };
                let mut first = true;
                for k in &columns {
                    let v = get(&row, k)?;
                    if v.is_none() {
                        continue;
                    }
                    let initial = if first { &prefix } else { &continuation };
                    self.wrapped(
                        &format!(
                            "{initial}[bold]{}:[/] {}",
                            label(k)?,
                            escape(py, &cell(&v, width)?)?
                        ),
                        true,
                    )?;
                    first = false;
                }
                if first {
                    self.0.call_method1("print", (prefix.trim_end(),))?;
                }
            }
        } else {
            let table = py.import("rich.table")?.call_method(
                "Table",
                (),
                Some(&kwargs!(py,"show_lines"=>false)),
            )?;
            if numbered {
                table.call_method(
                    "add_column",
                    ("#",),
                    Some(&kwargs!(py,"justify"=>"right","style"=>"cyan","no_wrap"=>true)),
                )?;
            }
            for key in &columns {
                table.call_method(
                    "add_column",
                    (label(key)?,),
                    Some(&kwargs!(py,"no_wrap"=>plan.get_item("nowrap")?.contains(key)?)),
                )?;
            }
            for (i, row) in rows.iter().enumerate() {
                let mut cells = Vec::new();
                if numbered {
                    cells.push((i + 1).to_string());
                }
                for key in &columns {
                    cells.push(escape(py, &cell(&get(&row, key)?, width)?)?);
                }
                table.call_method1("add_row", PyTuple::new(py, cells)?)?;
            }
            self.0.call_method1("print", (table,))?;
        }
        let copies = plan.get_item("copies")?;
        if copies.is_truthy()? {
            self.0
                .call_method1("print", ("[dim]Copyable selectors:[/]",))?;
            for copy in copies.try_iter()? {
                let copy = copy?;
                let i = copy.get_item(0)?.extract::<usize>()?;
                let key = copy.get_item(1)?.extract::<String>()?;
                let name = copy.get_item(2)?.extract::<Option<String>>()?;
                let row = rows.get_item(i)?;
                let title = if let Some(name) = name {
                    literal(&row.get_item(name)?)?
                } else {
                    format!("item {}", i + 1)
                };
                self.wrapped(
                    &format!(
                        "  {}. {} ({}): {}",
                        i + 1,
                        title,
                        labels.get_item(&key)?,
                        literal(&row.get_item(&key)?)?
                    ),
                    false,
                )?;
            }
        }
        Ok(())
    }
}
