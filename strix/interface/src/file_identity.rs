//! Compare local file metadata before and after reading a reviewed file.
//! Windows path stat and handle stat can report different clocks as ctime.
//! Use handle timestamps throughout, checking the path's identity first.
use crate::api::{cloud_error, Obj};
use pyo3::prelude::*;

fn changed(py: Python<'_>, name: &str) -> PyResult<PyErr> {
    cloud_error(
        py,
        &format!("{name} changed while the source archive was being built; retry."),
    )
}

fn regular(info: &Obj<'_>) -> PyResult<bool> {
    Ok(info.getattr("st_mode")?.extract::<u32>()? & 0o170000 == 0o100000)
}

fn same_file(path: &Obj<'_>, handle: &Obj<'_>) -> PyResult<bool> {
    if !regular(handle)? {
        return Ok(false);
    }
    for key in [
        "st_dev",
        "st_ino",
        "st_size",
        "st_mtime_ns",
        "st_birthtime_ns",
    ] {
        if !path.getattr(key)?.eq(handle.getattr(key)?)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[pyfunction]
pub(super) fn _selection_stat<'p>(path: &Obj<'p>, info: &Obj<'p>, name: &str) -> PyResult<Obj<'p>> {
    if !cfg!(windows) {
        return Ok(info.clone());
    }
    let py = path.py();
    let os = py.import("os")?;
    let fd = os.call_method1("open", (path, os.getattr("O_RDONLY")?))?;
    let result = os.call_method1("fstat", (&fd,));
    os.call_method1("close", (fd,))?;
    let handle = result?;
    if !same_file(info, &handle)? {
        return Err(changed(py, name)?);
    }
    Ok(handle)
}

fn matches(item: &Obj<'_>, info: &Obj<'_>) -> PyResult<bool> {
    if !regular(info)? {
        return Ok(false);
    }
    for (selected, current) in [
        ("size", "st_size"),
        ("device", "st_dev"),
        ("inode", "st_ino"),
        ("mtime_ns", "st_mtime_ns"),
        ("ctime_ns", "st_ctime_ns"),
    ] {
        if !item.getattr(selected)?.eq(info.getattr(current)?)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[pyfunction]
pub(super) fn _check_file_identity(item: &Obj<'_>, descriptor: i32) -> PyResult<()> {
    let py = item.py();
    let info = py.import("os")?.call_method1("fstat", (descriptor,))?;
    if !matches(item, &info)? {
        return Err(changed(
            py,
            &item.getattr("archive_name")?.extract::<String>()?,
        )?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_change_time_is_compared_only_with_handle_change_time() -> PyResult<()> {
        Python::attach(|py| {
            let make = py.import("types")?.getattr("SimpleNamespace")?;
            let path = make.call0()?;
            let handle = make.call0()?;
            let item = make.call0()?;
            for (name, key, value) in [
                ("size", "st_size", 10),
                ("device", "st_dev", 3),
                ("inode", "st_ino", 42),
                ("mtime_ns", "st_mtime_ns", 100),
            ] {
                path.setattr(key, value)?;
                handle.setattr(key, value)?;
                item.setattr(name, value)?;
            }
            path.setattr("st_birthtime_ns", 1)?;
            path.setattr("st_ctime_ns", 1)?;
            handle.setattr("st_birthtime_ns", 1)?;
            handle.setattr("st_ctime_ns", 100)?;
            handle.setattr("st_mode", 0o100644)?;
            item.setattr("ctime_ns", 100)?;
            assert!(same_file(&path, &handle)?);
            assert!(matches(&item, &handle)?);
            handle.setattr("st_birthtime_ns", 2)?;
            assert!(!same_file(&path, &handle)?);
            handle.setattr("st_birthtime_ns", 1)?;
            for key in [
                "st_mode",
                "st_dev",
                "st_ino",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            ] {
                let original = handle.getattr(key)?;
                handle.setattr(key, 0)?;
                assert!(!matches(&item, &handle)?, "{key}");
                handle.setattr(key, original)?;
            }
            Ok(())
        })
    }
}
