use super::*;
use std::{path::Path, thread};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("strix-identity-{}", new_id().unwrap())))
    }
    fn file(&self) -> PathBuf {
        self.0.join("cli-identity.json")
    }
    fn get(&self, name: Option<&str>) -> Result<Value> {
        prepare(Request {
            directory: self.0.clone(),
            device_name: name.map(str::to_owned),
        })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn stable_private_id_and_normalized_label() -> Result<()> {
    let root = Fixture::new();
    let first = root.get(None)?;
    let id = first["client_instance_id"].as_str().unwrap();
    assert_eq!(id.len(), 36);
    assert_eq!(
        id.split('-').map(str::len).collect::<Vec<_>>(),
        [8, 4, 4, 4, 12]
    );
    assert_eq!(&id[14..15], "4");
    assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    assert_eq!(first["device_name"], default_name(id));
    assert_eq!(first.as_object().unwrap().len(), 2);
    let second = root.get(Some("  Build  \t laptop  "))?;
    assert_eq!(second["client_instance_id"], id);
    assert_eq!(second["device_name"], "Build laptop");
    assert_eq!(root.get(None)?, second);
    assert_eq!(root.get(Some(" \n "))?, first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(root.file().metadata()?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

#[test]
fn invalid_label_preserves_original_bytes() -> Result<()> {
    let root = Fixture::new();
    let name = "雪".repeat(80);
    assert_eq!(root.get(Some(&name))?["device_name"], name);
    let bytes = fs::read(root.file())?;
    for invalid in [&"雪".repeat(81), "bad\x1bname"] {
        assert!(root.get(Some(invalid))?["error"].is_string());
        assert_eq!(fs::read(root.file())?, bytes);
    }
    Ok(())
}

#[test]
fn recovers_bad_json_and_drops_unknown_fields() -> Result<()> {
    let root = Fixture::new();
    fs::create_dir(&root.0)?;
    for raw in ["{", "null", "[]", r#"{"client_instance_id":"short"}"#] {
        fs::write(root.file(), raw)?;
        assert_eq!(
            root.get(None)?["client_instance_id"]
                .as_str()
                .unwrap()
                .len(),
            36
        );
    }
    fs::write(
        root.file(),
        r#"{"client_instance_id":"existing","device_name":"  My    CLI ","extra":"ignored"}"#,
    )?;
    let result = root.get(None)?;
    assert_eq!(
        result,
        json!({"client_instance_id":"existing","device_name":"My CLI"})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(root.file())?)?,
        result
    );
    Ok(())
}

#[test]
fn concurrent_initialization_uses_one_identity() {
    let root = Fixture::new();
    thread::scope(|scope| {
        let jobs: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| root.get(None).unwrap()))
            .collect();
        let expected = root.get(None).unwrap();
        for job in jobs {
            assert_eq!(job.join().unwrap(), expected);
        }
    });
}

#[test]
fn refuses_relative_paths_and_non_files() -> Result<()> {
    assert!(prepare(Request {
        directory: Path::new("relative").to_owned(),
        device_name: None
    })
    .is_err());
    let root = Fixture::new();
    fs::create_dir_all(root.file())?;
    assert!(root.get(None).is_err());
    assert!(root.file().is_dir());
    Ok(())
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_and_legacy_permissions_are_repaired() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = Fixture::new();
    let original = root.get(None)?;
    fs::set_permissions(root.file(), fs::Permissions::from_mode(0o644))?;
    assert_eq!(root.get(None)?, original);
    assert_eq!(root.file().metadata()?.permissions().mode() & 0o777, 0o600);
    let target = root.0.join("other");
    fs::rename(root.file(), &target)?;
    symlink(&target, root.file())?;
    assert!(root.get(Some("changed")).is_err());
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(target)?)?,
        original
    );
    Ok(())
}
