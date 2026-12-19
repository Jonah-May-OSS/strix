use super::*;

const BLOCK: usize = 1024 * 1024;

fn closing<'p, T>(file: Obj<'p>, use_file: impl FnOnce(&Obj<'p>) -> PyResult<T>) -> PyResult<T> {
    let result = use_file(&file);
    file.call_method0("close")?;
    result
}

fn copy_checked(
    m: &Module<'_>,
    item: &Obj<'_>,
    stream: &Obj<'_>,
    target: &Obj<'_>,
) -> PyResult<()> {
    let mut remaining = item.getattr("size")?.extract::<usize>()?;
    while remaining > 0 {
        let chunk = stream.call_method1("read", (remaining.min(BLOCK),))?;
        let len = chunk.len()?;
        if len == 0 {
            break;
        }
        target.call_method1("write", (chunk,))?;
        remaining -= len;
    }
    m.call_method1(
        "_check_file_identity",
        (item, stream.call_method0("fileno")?),
    )?;
    if remaining != 0 || stream.call_method1("read", (1,))?.is_truthy()? {
        let name = item.getattr("archive_name")?;
        return Err(cloud_error(
            m.py(),
            &format!("{name} changed while the source archive was being built; retry."),
        )?);
    }
    Ok(())
}

fn add_file(m: &Module<'_>, zip: &Module<'_>, archive: &Obj<'_>, item: &Obj<'_>) -> PyResult<()> {
    let py = m.py();
    let os = py.import("os")?;
    let flags = os.getattr("O_RDONLY")?.extract::<i32>()?
        | attr(&os, "O_NOFOLLOW")?
            .extract::<Option<i32>>()?
            .unwrap_or_default();
    let name = item.getattr("archive_name")?;
    let fd = match os.call_method1("open", (item.getattr("path")?, flags)) {
        Ok(fd) => fd,
        Err(e) => return Err(failed(py, &format!("could not safely read {name}"), e)?),
    };
    let stream = match os.call_method1("fdopen", (&fd, "rb")) {
        Ok(stream) => stream,
        Err(e) => {
            os.call_method1("close", (fd,))?;
            return Err(e);
        }
    };
    closing(stream, |stream| {
        m.call_method1(
            "_check_file_identity",
            (item, stream.call_method0("fileno")?),
        )?;
        // Preserve the reviewed ZIP's timestamp, permissions and ZIP64 encoding.
        let info = zip.call_method1("ZipInfo", (name,))?;
        info.setattr("compress_type", zip.getattr("ZIP_DEFLATED")?)?;
        info.setattr("external_attr", 0o100644u32 << 16)?;
        let target =
            archive.call_method("open", (info, "w"), Some(&kw!(py,"force_zip64"=>true)))?;
        closing(target, |target| copy_checked(m, item, stream, target))
    })
}

#[pyfunction(pass_module)]
fn _write_archive(
    m: &Module<'_>,
    destination: &Obj<'_>,
    files: &Bound<'_, PyTuple>,
) -> PyResult<()> {
    let py = m.py();
    let zip = py.import("zipfile")?;
    let opts = kw!(py,"compression"=>zip.getattr("ZIP_DEFLATED")?,"compresslevel"=>6);
    let file = zip.call_method("ZipFile", (destination, "w"), Some(&opts))?;
    closing(file, |archive| {
        for item in files.iter() {
            add_file(m, &zip, archive, &item)?;
        }
        Ok(())
    })
}

#[pyfunction]
fn _sha256(path: &Obj<'_>) -> PyResult<String> {
    let digest = path.py().import("hashlib")?.call_method0("sha256")?;
    closing(path.call_method1("open", ("rb",))?, |stream| {
        loop {
            let chunk = stream.call_method1("read", (BLOCK,))?;
            if chunk.is_empty()? {
                break;
            }
            digest.call_method1("update", (chunk,))?;
        }
        digest.call_method0("hexdigest")?.extract()
    })
}

fn unlink(path: &Obj<'_>) -> PyResult<()> {
    path.call_method("unlink", (), Some(&kw!(path.py(),"missing_ok"=>true)))?;
    Ok(())
}

#[pyfunction]
fn remove_bundle(bundle: &Obj<'_>) -> PyResult<()> {
    unlink(&bundle.getattr("archive_path")?)
}

#[pyfunction(pass_module,signature=(value,*,include_hidden,include_sensitive,include_archives,exclude))]
fn prepare_source<'p>(
    m: &Module<'p>,
    value: &Obj<'p>,
    include_hidden: bool,
    include_sensitive: bool,
    include_archives: bool,
    exclude: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let source = m
        .call_method1("Path", (value,))?
        .call_method0("expanduser")?
        .call_method0("resolve")?;
    if !source.call_method0("is_dir")?.is_truthy()? {
        if source.call_method0("is_file")?.is_truthy()?
            && (policy(py)?
                .call_method1("_archive_name", (source.getattr("name")?,))?
                .is_truthy()?
                || m.call_method1("_has_archive_magic", (&source,))?
                    .is_truthy()?)
        {
            let opts = kw!(py,"next_step"=>"Extract the archive and pass the directory to --source. Strix packs the directory and excludes dependencies, build output, and secret-like files. Add --dry-run --show-files to review the selection first.");
            let msg = format!("--source must be a directory, not an archive: {source}");
            return Err(PyErr::from_value(http(py)?.call_method(
                "CloudError",
                (msg,),
                Some(&opts),
            )?));
        }
        return Err(cloud_error(
            py,
            &format!("--source must be a directory: {source}"),
        )?);
    }
    let opts = kw!(py,"include_hidden"=>include_hidden,"include_sensitive"=>include_sensitive,"include_archives"=>include_archives,"exclude"=>exclude);
    let manifest = m.call_method("select_source", (source,), Some(&opts))?;
    let files = manifest.getattr("files")?;
    if files.is_empty()? {
        return Err(cloud_error(
            py,
            "no files remain after applying source upload exclusions.",
        )?);
    }
    let opts = kw!(py,"prefix"=>"strix-source-","suffix"=>".zip","delete"=>false);
    let tmp = py
        .import("tempfile")?
        .call_method("NamedTemporaryFile", (), Some(&opts))?;
    let path = closing(tmp, |handle| {
        m.call_method1("Path", (handle.getattr("name")?,))
    })?;
    let build = || -> PyResult<Obj<'p>> {
        m.call_method1("_write_archive", (&path, files))?;
        let size = path.call_method0("stat")?.getattr("st_size")?;
        if size.gt(m.getattr("MAX_ARCHIVE_BYTES")?)? {
            return Err(PyErr::from_value(
                m.call_method1("_archive_too_large_error", (&manifest, size))?,
            ));
        }
        let digest = m.call_method1("_sha256", (&path,))?;
        m.call_method1("SourceBundle", (manifest, &path, size, digest))
    };
    // The caller owns the temporary file only after the complete receipt exists.
    let result = build();
    if result.is_err() {
        unlink(&path)?;
    }
    result
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(m, _write_archive, _sha256, remove_bundle, prepare_source)
}
