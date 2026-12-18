use super::*;

#[test]
fn numeric_comparison() {
    for (latest, current, expected) in [
        ("1.2.0", "1.1.0", true),
        ("1.1.0", "1.1.0", false),
        ("1.0.9", "1.1.0", false),
        ("2.0.0", "1.99.99", true),
        ("1.10.0", "1.9.0", true),
        ("v1.2.0", "1.1.0", true),
        ("not-a-version", "1.1.0", false),
        ("1.2.0", "unknown", false),
    ] {
        assert_eq!(newer(latest, current), expected, "{latest} vs {current}");
    }
    for invalid in ["", "..", "1..0", "1.2/../file", "1.-1", "1.0+local", "vv1"] {
        assert!(parse(invalid).is_none());
    }
}

#[test]
fn platform_mapping() {
    for (os, cpu, want) in [
        ("Linux", "x86_64", Some("linux-x86_64")),
        ("Linux", "aarch64", Some("linux-arm64")),
        ("Linux", "arm64", Some("linux-arm64")),
        ("Darwin", "arm64", Some("macos-arm64")),
        ("Darwin", "riscv64", None),
        ("Windows", "AMD64", Some("windows-x86_64")),
        ("Windows", "arm64", None),
        ("unknown", "x86_64", None),
    ] {
        assert_eq!(target(os, cpu).as_deref(), want);
    }
}

#[test]
fn cache_freshness_and_skips() {
    let mut c = json!({"latest_version":"9.9.9","skipped_version":"9.9.9","checked_at":100.0});
    assert_eq!(
        status(&c, "1.0", true, 100.0),
        json!({"fresh":true,"available":null})
    );
    assert_eq!(
        status(&c, "1.0", false, 100.0 + DAY),
        json!({"fresh":false,"available":"9.9.9"})
    );
    assert_eq!(status(&c, "1.0", false, 99.0)["fresh"], false);
    c["latest_version"] = json!("9.9.10");
    assert_eq!(status(&c, "1.0", true, 101.0)["available"], "9.9.10");
    assert!(status(&c, "9.9.10", true, 101.0)["available"].is_null());
    c["latest_version"] = json!("broken");
    assert_eq!(
        status(&c, "1.0", true, 101.0),
        json!({"fresh":false,"available":null})
    );
}

#[test]
fn atomic_cache_roundtrip() -> Result<()> {
    let root = std::env::temp_dir().join(format!("strix-update-test-{}", std::process::id()));
    fs::create_dir_all(&root)?;
    let path = root.join("update-check.json");
    fs::write(&path, b"{not json")?;
    assert_eq!(load(&path)?, json!({}));
    handle(
        Request::Skip {
            cache: path.clone(),
            version: "9.9.9".into(),
        },
        100.,
    )?;
    handle(
        Request::Record {
            cache: path.clone(),
            version: "1.2.3".into(),
        },
        123.,
    )?;
    assert_eq!(
        load(&path)?,
        json!({"skipped_version":"9.9.9","latest_version":"1.2.3","checked_at":123.0})
    );
    assert!(load(&root.join("other.json")).is_err());
    fs::remove_file(path)?;
    fs::remove_dir(root)?;
    Ok(())
}

#[test]
fn package_manager_commands() {
    for (frozen, prefix, method, command) in [
        (true, "/uv/tools/strix", "binary", "strix --update"),
        (
            false,
            r"C:\apps\pipx\venvs\strix",
            "pipx",
            "pipx upgrade strix-agent",
        ),
        (false, "/home/me/pipx", "pipx", "pipx upgrade strix-agent"),
        (
            false,
            "/home/me/uv/tools/strix",
            "uv",
            "uv tool upgrade strix-agent",
        ),
        (
            false,
            "/opt/pipx-other",
            "pip",
            "pip install --upgrade strix-agent",
        ),
    ] {
        let result = installation(frozen, prefix);
        assert_eq!(result["method"], method);
        assert_eq!(result["commands"][method], command);
    }
}

#[test]
fn notices_suppress_invalid_current_skipped_and_older_releases() {
    for (version, current, skipped) in [
        ("1.0", "1.0", ""),
        ("1.0", "2.0", ""),
        ("9.9.9", "unknown", ""),
        ("9.9.9", "[red]1.0", ""),
        ("9.9.9[link]", "1.0", ""),
        (" v9.9.9 ", "1.0", "9.9.9"),
        ("9.9.9", "1.0", "v9.9.9"),
    ] {
        let data = json!({"latest_version":version,"skipped_version":skipped});
        for interactive in [true, false] {
            assert_eq!(
                notice(&data, current, false, "", interactive, 100.),
                json!({})
            );
        }
    }
    assert_eq!(notice(&json!({}), "1.0", false, "", false, 100.), json!({}));
}

#[test]
fn notices_use_one_normalized_release_and_the_detected_installation() {
    let data = json!({"latest_version":" v9.9.10 ","skipped_version":"9.9.9"});
    for (binary, prefix, method) in [
        (true, "", "binary"),
        (false, "/uv/tools/strix", "uv"),
        (false, "/pipx/env", "pipx"),
        (false, "", "pip"),
    ] {
        let show = |interactive| notice(&data, "1.0", binary, prefix, interactive, 100.);
        let info = show(false);
        let line = info["lines"][0].as_str().unwrap();
        assert!(line.contains("9.9.10") && line.contains(command(method)));
        assert!(info.get("prompt").is_none());
        let prompt = show(true);
        assert_eq!(prompt["method"], method);
        assert_eq!(prompt["version"], "9.9.10");
        assert_eq!(prompt["choices"], json!(["y", "n", "s"]));
        assert_eq!(prompt["default"], "n");
        assert!(!prompt["lines"][1]
            .as_str()
            .unwrap()
            .contains(command(method)));
    }
}
