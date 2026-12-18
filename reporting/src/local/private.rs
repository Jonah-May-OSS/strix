use crate::bundle;
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

fn ensure_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

pub(super) fn first_run(dir: &Path) -> io::Result<bool> {
    if !dir.is_absolute() || dir.file_name().is_none_or(|name| name != ".strix") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    ensure_dir(dir)?;
    match fs::File::create_new(dir.join(".seen")) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    ensure_dir(dir)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("no temporary file entropy"))?;
    let tmp = dir.join(format!(
        ".strix-private-{:032x}.tmp",
        u128::from_le_bytes(nonce)
    ));
    let mut file = bundle::output(&tmp)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.flush())
        .and_then(|()| file.get_ref().sync_all());
    drop(file);
    if let Err(error) = result.and_then(|()| fs::rename(&tmp, path)) {
        if let Err(cleanup) = fs::remove_file(&tmp) {
            if cleanup.kind() != io::ErrorKind::NotFound {
                return Err(io::Error::other(format!(
                    "private temporary file {} may remain",
                    tmp.display()
                )));
            }
        }
        return Err(error);
    }
    Ok(())
}
