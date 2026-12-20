//! Display the exact local archive under review. Refuse an invalid or stale
//! digest even when another approval flag was also supplied.
use crate::api::*;

fn approved(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}

#[pyfunction]
fn _validate_source_digest_approval<'p>(
    args: &Obj<'p>,
    bundle: &Obj<'p>,
) -> PyResult<Option<Obj<'p>>> {
    let py = args.py();
    let supplied = attr(args, "approve_sha256")?;
    if supplied.is_none() {
        return Ok(None);
    }
    let Some(digest) = supplied.extract::<String>().ok().filter(|v| approved(v)) else {
        return Err(cloud_error(
            py,
            "--approve-sha256 must be exactly 64 hexadecimal characters.",
        )?);
    };
    if !bundle
        .getattr("archive_sha256")?
        .eq(digest.to_ascii_lowercase())?
    {
        return Err(cloud_error(
            py,
            concat!(
                "source archive SHA-256 does not match --approve-sha256; review a fresh ",
                "--dry-run before uploading."
            ),
        )?);
    }
    Ok(Some(supplied))
}

fn review(console: &Obj<'_>, args: &Obj<'_>, bundle: &Obj<'_>, as_json: bool) -> PyResult<()> {
    let py = args.py();
    let digest = _validate_source_digest_approval(args, bundle)?;
    if attr(args, "dry_run")?.is_truthy()? || attr(args, "yes")?.is_truthy()? || digest.is_some() {
        return Ok(());
    }
    if as_json || !tty(py, "stdin")? || !tty(py, "stdout")? {
        return Err(cloud_error(
            py,
            concat!(
                "source upload requires explicit approval in non-interactive mode. ",
                "Review with --dry-run --show-files, then rerun with ",
                "--approve-sha256 <reviewed hash>; use --yes only for a deliberate ",
                "one-shot approval of the snapshot built by that invocation."
            ),
        )?);
    }
    let manifest = bundle.getattr("manifest")?;
    let files = manifest.getattr("files")?;
    let builtins = py.import("builtins")?;
    let count = builtins.call_method1("format", (files.len()?, ","))?;
    let excluded = manifest.getattr("excluded")?.call_method0("values")?;
    let skipped =
        builtins.call_method1("format", (builtins.call_method1("sum", (excluded,))?, ","))?;
    let size = crate::cloud_display::_format_bytes(manifest.getattr("total_bytes")?.extract()?);
    let archive = crate::cloud_display::_format_bytes(bundle.getattr("archive_bytes")?.extract()?);
    say(
        console,
        &format!(
            "[bold]Local source upload[/]\n  {count} file(s), {size} ({archive} \
                compressed)\n  {skipped} path(s) excluded\n  Only the selected files will be \
                sent to Strix Cloud."
        ),
    )?;
    if attr(args, "show_files")?.is_truthy()? {
        say(console, &format!("\n[bold]Selected files ({count})[/]"))?;
        let opts = kw!(py,"soft_wrap"=>true);
        for file in files.try_iter()? {
            let label = markup(&file?.getattr("archive_name")?)?;
            console.call_method("print", (format!("  {label}"),), Some(&opts))?;
        }
    }
    let opts = kw!(py,"markup"=>false);
    let answer = console.call_method(
        "input",
        ("Upload this source and start the scan? [y/N]: ",),
        Some(&opts),
    )?;
    if !matches!(
        text(&answer)?.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ) {
        return Err(cloud_error(py, "source upload cancelled.")?);
    }
    Ok(())
}

#[pyfunction(signature=(console,args,*,as_json))]
fn prepare_scan_source<'p>(
    console: &Obj<'p>,
    args: &Obj<'p>,
    as_json: bool,
) -> PyResult<Option<Obj<'p>>> {
    let py = console.py();
    let source = attr(args, "source")?;
    if source.is_none() {
        for key in [
            "dry_run",
            "show_files",
            "include_hidden",
            "include_sensitive",
            "include_archives",
            "approve_sha256",
            "exclude",
        ] {
            if attr(args, key)?.is_truthy()? {
                return Err(cloud_error(
                    py,
                    "source upload options require --source DIRECTORY.",
                )?);
            }
        }
        return Ok(None);
    }
    let owner = py.import("strix.interface.cloud.source_scan")?;
    let options = PyDict::new(py);
    for key in ["include_hidden", "include_sensitive", "include_archives"] {
        options.set_item(key, attr(args, key)?.is_truthy()?)?;
    }
    options.set_item(
        "exclude",
        py.import("builtins")?
            .call_method1("getattr", (args, "exclude", PyList::empty(py)))?,
    )?;
    let bundle = owner.call_method("prepare_source", (source,), Some(&options))?;
    if let Err(e) = review(console, args, &bundle, as_json) {
        owner.call_method1("remove_bundle", (&bundle,))?;
        return Err(e);
    }
    Ok(Some(bundle))
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    crate::upload_cleanup::register(m)?;
    export!(m, prepare_scan_source, _validate_source_digest_approval)
}

#[test]
fn reviewed_digest_has_exact_width_and_ascii_alphabet() {
    assert!(approved(&"fA".repeat(32)));
    assert!(!approved(&"f".repeat(63)));
    assert!(!approved(&"G".repeat(64)));
    assert!(!approved(&"é".repeat(32)));
}
