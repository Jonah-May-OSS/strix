use super::{measure, run, Result, BASE, TARGET};
use serde_json::{json, Value};
use std::{env, fs, path::Path};

fn nonce() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| "random generator unavailable")?;
    Ok(format!("{:032x}", u128::from_le_bytes(bytes)))
}

pub(super) fn isolated(f: impl FnOnce(&str) -> Result) -> Result {
    let path = env::temp_dir().join(format!("strix-benchmark-{}", nonce()?));
    let dir = path.to_str().ok_or("non-UTF8 temporary directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(dir)?;
    let result = f(dir);
    fs::remove_dir_all(dir)?;
    result
}

fn python(mode: &str, path: &str) -> Vec<String> {
    vec![
        env::var("PYTHON").unwrap_or_else(|_| "python".into()),
        format!("{BASE}/artifacts.py"),
        mode.into(),
        path.into(),
    ]
}

pub(super) fn markdown(dir: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(format!("{dir}/vulnerabilities"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "md") {
            names.push(
                path.file_name()
                    .unwrap()
                    .to_str()
                    .ok_or("non-UTF8 filename")?
                    .to_owned(),
            );
        }
    }
    names.sort();
    Ok(names)
}

fn check_bundle(left: &str, right: &str, size: usize) -> Result {
    let rows = |dir: &str| -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(format!(
            "{dir}/vulnerabilities.json"
        ))?)?)
    };
    let csv = |dir: &str| run(&python("csv", &format!("{dir}/vulnerabilities.csv")), None);
    let expected = rows(left)?;
    if expected.as_array().map(Vec::len) != Some(size) || expected != rows(right)? {
        return Err("JSON mismatch".into());
    }
    if csv(left)? != csv(right)? {
        return Err("index mismatch".into());
    }
    let files = markdown(left)?;
    if files.len() != size || files != markdown(right)? {
        return Err("Markdown file set mismatch".into());
    }
    for file in files {
        let read = |dir: &str| fs::read(format!("{dir}/vulnerabilities/{file}"));
        if read(left)? != read(right)? {
            return Err(format!("Markdown mismatch for {file}").into());
        }
    }
    Ok(())
}

pub(super) fn pages() -> Result {
    isolated(|dir| {
        fs::copy(
            format!("{TARGET}/report-50000.json"),
            format!("{dir}/vulnerabilities.json"),
        )?;
        let queries = json!([[1, null], [2, null], [999, "vuln-049999"]]).to_string();
        let read = |mode: &str| -> Result<([f64; 3], [Value; 3])> {
            let bytes = run(&python(mode, dir), Some(&queries))?;
            Ok(serde_json::from_slice(&bytes)?)
        };
        let reference = read("baseline-pages")?.1;
        let mut samples = [[[0.; 3]; 5]; 2];
        let modes = ["baseline-pages", "pages"];
        for (round, first) in [0, 1, 0, 1, 0].into_iter().enumerate() {
            for i in [first, 1 - first] {
                let (times, results) = read(modes[i])?;
                if results != reference {
                    return Err("viewer payloads differ".into());
                }
                samples[i][round] = times;
            }
        }
        println!("runtime,first_page_ms,next_page_ms,detail_ms");
        for (label, rows) in ["python", "native"].into_iter().zip(samples).rev() {
            let [first, next, detail] = super::medians(rows);
            println!("{label},{first:.3},{next:.3},{detail:.3}");
        }
        Ok(())
    })
}

pub(super) fn bundles() -> Result {
    println!("rows,runtime,wall_ms,cpu_ms,peak_kib");
    for size in [1, 1000] {
        isolated(|dir| {
            fs::copy(
                format!("{TARGET}/report-{size}.json"),
                format!("{dir}/vulnerabilities.json"),
            )?;
            let names = ["python", "rust", "bridge"];
            let commands = [
                python("python", dir),
                vec![
                    format!("{TARGET}/report-bench"),
                    "export".into(),
                    "bundle".into(),
                    dir.into(),
                    "-o".into(),
                    format!("{dir}/rust"),
                ],
                python("bridge", dir),
            ];
            for cmd in &commands {
                run(cmd, None)?;
            }
            for name in &names[1..] {
                check_bundle(&format!("{dir}/python"), &format!("{dir}/{name}"), size)?;
            }
            let times = measure(&commands, None, |index| {
                fs::remove_dir_all(Path::new(dir).join(names[index]))?;
                Ok(())
            })?;
            for (name, [wall, cpu, rss]) in names.into_iter().zip(times) {
                println!(
                    "{size},{name},{:.3},{:.3},{rss:.0}",
                    wall * 1000.,
                    cpu * 1000.
                );
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn inventory(size: usize) -> Result<Vec<Value>> {
    let sample: Vec<Value> = serde_json::from_str(include_str!("../../example.json"))?;
    if sample.is_empty() {
        return Err("empty sample".into());
    }
    Ok(sample
        .into_iter()
        .cycle()
        .take(size)
        .enumerate()
        .map(|(i, mut row)| {
            row["id"] = json!(i.to_string());
            row["title"] = json!(format!("Inventory-{i:05}"));
            row
        })
        .collect())
}

pub(super) fn pdfs() -> Result {
    println!("rows,runtime,wall_ms,cpu_ms,peak_kib,pdf_bytes");
    for count in [1, 100] {
        isolated(|dir| {
            let rows = inventory(count)?;
            fs::write(
                format!("{dir}/run.json"),
                r#"{"run_name":"Inventory","status":"completed"}"#,
            )?;
            fs::write(
                format!("{dir}/vulnerabilities.json"),
                serde_json::to_vec(&rows)?,
            )?;
            let commands = [
                python("pdf", dir),
                vec![
                    format!("{TARGET}/report-bench"),
                    "pdf".into(),
                    dir.into(),
                    "--password-stdin".into(),
                    "-o".into(),
                    "-".into(),
                ],
            ];
            let password = nonce()?;
            let mut sizes = [0; 2];
            for (cmd, bytes) in commands.iter().zip(&mut sizes) {
                let body = run(cmd, Some(&password))?;
                *bytes = body.len();
                let file = format!("{dir}/verify.pdf");
                fs::write(&file, body)?;
                let text = String::from_utf8(run(&python("verify", &file), Some(&password))?)?;
                fs::remove_file(file)?;
                if rows
                    .iter()
                    .any(|r| !text.contains(r["title"].as_str().unwrap()))
                {
                    return Err(format!("missing PDF title for {cmd:?}").into());
                }
            }
            let times = measure(&commands, Some(&password), |_| Ok(()))?;
            for ((name, [wall, cpu, rss]), bytes) in
                ["python", "rust"].into_iter().zip(times).zip(sizes)
            {
                println!(
                    "{count},{name},{:.3},{:.3},{rss:.0},{bytes}",
                    wall * 1000.,
                    cpu * 1000.
                );
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_pdf_row_has_a_unique_title() -> Result {
        let rows = inventory(100)?;
        assert_eq!(rows.len(), 100);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["title"], format!("Inventory-{i:05}"));
            assert_eq!(row["id"], i.to_string());
        }
        Ok(())
    }
    #[test]
    fn temporary_runs_are_cleaned_on_failure() {
        let mut path = String::new();
        let error = isolated(|dir| {
            path = dir.to_owned();
            fs::write(format!("{dir}/sample"), "synthetic")?;
            Err("expected".into())
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "expected");
        assert!(!Path::new(&path).exists());
    }
}
