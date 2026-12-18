//! Network access is separate from the offline cache protocol. Never install or
//! execute a release here. Only create new files in the caller's staging directory.
use super::{parse, target};
use crate::{tracker, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    time::Duration,
};

const RELEASES: &str = "https://api.github.com/repos/usestrix/strix/releases";
const PYPI: &str = "https://pypi.org/pypi/strix-agent/json";
const LIMIT: u64 = 1 << 30;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Latest {
        binary: bool,
        strict: bool,
    },
    Stage {
        version: String,
        platform: String,
        directory: PathBuf,
        strict: bool,
    },
}

fn client(strict: bool, seconds: u64) -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(tracker::tls_config(strict).build())
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(seconds)))
        .max_redirects(5)
        .build()
        .new_agent()
}

fn metadata(url: &str, strict: bool) -> Result<Value> {
    let mut response = client(strict, 5).get(url).call()?;
    let data = response
        .body_mut()
        .with_config()
        .limit(4 << 20)
        .read_to_vec()?;
    Ok(serde_json::from_slice(&data)?)
}

fn latest(data: &Value, binary: bool) -> Result<&str> {
    let version = if binary {
        &data["tag_name"]
    } else {
        &data["info"]["version"]
    };
    let raw = version
        .as_str()
        .filter(|v| parse(v).is_some())
        .ok_or("invalid version")?;
    Ok(raw.trim().trim_start_matches('v'))
}

fn digest(data: &Value, name: &str) -> Result<[u8; 32]> {
    let assets = data["assets"].as_array().ok_or("missing release assets")?;
    let hex = assets
        .iter()
        .find(|asset| asset["name"] == name)
        .and_then(|asset| asset["digest"].as_str())
        .and_then(|s| s.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("missing release SHA-256")?;
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
    }
    Ok(bytes)
}

fn verified(mut input: impl Read, mut output: impl Write, expected: [u8; 32]) -> Result<()> {
    let mut hash = Sha256::new();
    let mut buf = [0; 65536];
    let mut size = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > LIMIT {
            return Err("release archive too large".into());
        }
        hash.update(&buf[..n]);
        output.write_all(&buf[..n])?;
    }
    if size == 0 || hash.finalize()[..] != expected {
        return Err("release checksum mismatch".into());
    }
    Ok(())
}

fn copy_binary(reader: impl Read, output: &mut impl Write, size: u64) -> Result<()> {
    if size == 0 || size > LIMIT || io::copy(&mut reader.take(size + 1), output)? != size {
        return Err("invalid release binary size".into());
    }
    Ok(())
}

// Release CI produces single-file archives. Do not interpret archive paths,
// permissions, links or other metadata as filesystem instructions.
#[cfg(windows)]
fn extract(input: impl Read + Seek, output: &mut impl Write, name: &str) -> Result<()> {
    let mut zip = zip::ZipArchive::new(input)?;
    if zip.len() != 1 {
        return Err("unexpected ZIP contents".into());
    }
    let mut entry = zip.by_index(0)?;
    if entry.name_raw() != name.as_bytes() || !entry.is_file() || entry.is_symlink() {
        return Err("unexpected ZIP entry".into());
    }
    let size = entry.size();
    copy_binary(&mut entry, output, size)
}

#[cfg(not(windows))]
fn extract(input: impl Read + Seek, output: &mut impl Write, name: &str) -> Result<()> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(input).take(LIMIT + 65536));
    let mut entries = tar.entries()?.raw(true);
    let entry = entries.next().ok_or("empty release")??;
    if !entry.header().entry_type().is_file() || entry.path_bytes().as_ref() != name.as_bytes() {
        return Err("unexpected tar entry".into());
    }
    let size = entry.size();
    copy_binary(entry, output, size)?;
    if entries.next().is_some() {
        return Err("unexpected tar contents".into());
    }
    Ok(())
}

fn stage(version: &str, platform: &str, directory: &Path, strict: bool) -> Result<()> {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    };
    if target(os, std::env::consts::ARCH).as_deref() != Some(platform)
        || parse(version).is_none()
        || !version.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        || !directory.is_absolute()
        || !directory.symlink_metadata()?.is_dir()
    {
        return Err("invalid release staging request".into());
    }
    let base = format!("strix-{version}-{platform}");
    let (asset, name) = if cfg!(windows) {
        (format!("{base}.zip"), format!("{base}.exe"))
    } else {
        (format!("{base}.tar.gz"), base)
    };
    let info = metadata(&format!("{RELEASES}/tags/v{version}"), strict)?;
    let expected = digest(&info, &asset)?;
    let url = format!("https://github.com/usestrix/strix/releases/download/v{version}/{asset}");
    let mut response = client(strict, 60).get(&url).call()?;
    let mut archive = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(directory.join("release.archive"))?;
    verified(response.body_mut().as_reader(), &mut archive, expected)?;
    archive.rewind()?;
    let mut file = File::create_new(directory.join("strix.new"))?;
    extract(archive, &mut file, &name)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    file.sync_all()?;
    Ok(())
}

pub fn run(input: impl Read, output: impl Write) -> Result<()> {
    let request = serde_json::from_reader(input.take(65536))?;
    let result = match request {
        Request::Latest { binary, strict } => {
            let url = if binary {
                format!("{RELEASES}/latest")
            } else {
                PYPI.to_owned()
            };
            json!({"version":latest(&metadata(&url,strict)?,binary)?})
        }
        Request::Stage {
            version,
            platform,
            directory,
            strict,
        } => {
            stage(&version, &platform, &directory, strict)?;
            json!({"staged":true})
        }
    };
    serde_json::to_writer(output, &result)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn lookup_validates_both_sources() {
        let data = json!({"tag_name":"v1.3.5","info":{"version":"2.0"}});
        assert_eq!(latest(&data, true).unwrap(), "1.3.5");
        assert_eq!(latest(&data, false).unwrap(), "2.0");
        assert!(latest(&json!({"tag_name":"../1"}), true).is_err());
        assert!(latest(&Value::Null, false).is_err());
    }

    #[test]
    fn exact_asset_and_checksum_required() {
        let data = json!({"assets":[{"name":"other"},{"name":"release","digest":format!("sha256:{:x}",Sha256::digest(b"strix"))}]});
        let expected = digest(&data, "release").unwrap();
        let mut buffer = Vec::new();
        verified(&b"strix"[..], &mut buffer, expected).unwrap();
        assert_eq!(buffer, b"strix");
        assert!(verified(&b"wrong"[..], io::sink(), expected).is_err());
        assert!(digest(&data, "other").is_err());
        assert!(digest(&data, "missing").is_err());
        for bad in ["a".repeat(63), "+0".repeat(32), "é".repeat(32)] {
            assert!(digest(
                &json!({"assets":[{"name":"release","digest":format!("sha256:{bad}")}]}),
                "release"
            )
            .is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn zip_only_copies_the_named_binary() {
        use zip::write::SimpleFileOptions;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("app.exe", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"fixture").unwrap();
        let data = zip.finish().unwrap().into_inner();
        let mut output = Vec::new();
        extract(Cursor::new(&data), &mut output, "app.exe").unwrap();
        assert_eq!(output, b"fixture");
        assert!(extract(Cursor::new(data), &mut io::sink(), "other.exe").is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn tar_rejects_links_and_unexpected_files() {
        for kind in [
            tar::EntryType::Regular,
            tar::EntryType::Symlink,
            tar::EntryType::Link,
        ] {
            let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(7);
            header.set_entry_type(kind);
            archive
                .append_data(&mut header, "app", &b"fixture"[..])
                .unwrap();
            let data = archive.into_inner().unwrap().finish().unwrap();
            let mut output = Vec::new();
            let result = extract(Cursor::new(&data), &mut output, "app");
            assert_eq!(result.is_ok(), kind.is_file());
            if kind.is_file() {
                assert_eq!(output, b"fixture");
            } else {
                assert!(output.is_empty());
            }
            assert!(extract(Cursor::new(data), &mut io::sink(), "other").is_err());
        }
    }

    #[test]
    fn invalid_inputs_fail_before_download() {
        assert!(stage("../v1", "windows-x86_64", &std::env::temp_dir(), false).is_err());
        assert!(stage("1", "other", &std::env::temp_dir(), false).is_err());
        for size in [0, 2, LIMIT + 1] {
            assert!(copy_binary(&b"x"[..], &mut io::sink(), size).is_err());
        }
    }
}
