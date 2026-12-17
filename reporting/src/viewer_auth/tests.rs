use super::*;

const BASE: &str = "https://example.invalid";
const EMAIL: &str = "sample@example.invalid";
const FUTURE: &str = "2099-01-01T00:00:00Z";
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut key = [0; 16];
        getrandom::fill(&mut key).unwrap();
        let root = std::env::temp_dir().join(format!("viewer-auth-{:x}", u128::from_le_bytes(key)));
        fs::create_dir(&root).unwrap();
        Self(root.join("viewer-auth.json"))
    }
    fn call(&self, op: Operation) -> Result<Value> {
        handle(Request {
            op,
            path: self.0.clone(),
        })
    }
    fn store(&self) -> Result<Value> {
        save(
            &self.0,
            BASE,
            EMAIL,
            &json!({"token":"private fixture","expires_at":FUTURE}),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0.parent().unwrap());
    }
}

#[test]
fn verify_status_and_idempotent_forget() -> Result<()> {
    let file = Fixture::new();
    let locked = json!({"email":null,"verified":false});
    assert_eq!(file.call(Operation::Status)?, locked);
    assert_eq!(file.store()?, json!({"email":EMAIL,"ok":true}));
    assert_eq!(
        file.call(Operation::Status)?,
        json!({"email":EMAIL,"verified":true})
    );
    assert_eq!(
        delivery_token(&file.0, BASE).as_deref(),
        Some("private fixture")
    );
    assert!(delivery_token(&file.0, "https://different.invalid").is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.0.metadata()?.permissions().mode() & 0o777, 0o600);
    }
    for _ in 0..2 {
        assert_eq!(file.call(Operation::Forget)?, json!({"ok":true}));
        assert_eq!(file.call(Operation::Status)?, locked);
        assert!(delivery_token(&file.0, BASE).is_none());
    }
    Ok(())
}

#[test]
fn expiry_accepts_iso_and_epoch_and_rejects_invalid_values() {
    for value in [
        json!(FUTURE),
        json!("2099-01-01T01:30:00+01:30"),
        json!("2099-01-01 00:00:00"),
        json!("2099-01-01"),
        json!(4070908800_i64),
        json!("4070908800.0"),
    ] {
        assert_eq!(expiry(&value), expiry(&json!(FUTURE)), "{value}");
        assert!(active(&value));
    }
    for value in [
        json!(null),
        json!(false),
        json!([]),
        json!(""),
        json!("later"),
        json!("NaN"),
        json!("inf"),
        json!("1e99"),
        json!("2099-02-30T00:00:00Z"),
    ] {
        assert!(expiry(&value).is_none(), "{value}");
    }
    assert!(!active(&json!(0)));
    assert!(!active(&json!("2000-01-01T00:00:00Z")));
}

#[test]
fn legacy_status_rechecks_expiry_without_disclosing_token() -> Result<()> {
    let file = Fixture::new();
    for (value, verified) in [
        (json!(FUTURE), true),
        (json!(4070908800_i64), true),
        (json!("4070908800"), true),
        (json!(10), false),
        (json!("bad"), false),
        (Value::Null, false),
    ] {
        fs::write(
            &file.0,
            serde_json::to_vec(&json!({"email":EMAIL,"token":"private","verified_at":value}))?,
        )?;
        assert_eq!(
            file.call(Operation::Status)?,
            json!({"email":EMAIL,"verified":verified})
        );
        assert!(delivery_token(&file.0, BASE).is_none());
    }
    for raw in [
        "{",
        "null",
        r#"{"email":"a"}"#,
        r#"{"email":"","token":"t","verified_at":"2099-01-01"}"#,
    ] {
        fs::write(&file.0, raw)?;
        assert_eq!(
            file.call(Operation::Status)?,
            json!({"email":null,"verified":false})
        );
    }
    Ok(())
}

#[test]
fn invalid_verification_never_replaces_current_record() -> Result<()> {
    let file = Fixture::new();
    file.store()?;
    let bytes = fs::read(&file.0)?;
    for reply in [
        json!(null),
        json!({}),
        json!({"token":"","expires_at":FUTURE}),
        json!({"token":"t"}),
        json!({"token":"t","expires_at":""}),
        json!({"token":"t","expires_at":"later"}),
        json!({"token":"t","expires_at":1}),
    ] {
        assert!(save(&file.0, BASE, EMAIL, &reply).is_err());
        assert_eq!(fs::read(&file.0)?, bytes);
    }
    Ok(())
}

#[test]
fn worker_rejects_unrelated_paths_and_does_not_echo_private_fields() -> Result<()> {
    let file = Fixture::new();
    file.store()?;
    let wrong = file.0.with_file_name("other.json");
    fs::write(&wrong, "keep")?;
    let input = format!(
        "{{bad\n{}\n{}\n{}\n",
        json!({"op":"forget","path":wrong}),
        json!({"op":"status","path":"viewer-auth.json"}),
        json!({"op":"status","path":file.0})
    );
    let mut bytes = Vec::new();
    stream(input.as_bytes(), &mut bytes)?;
    let output = String::from_utf8(bytes)?;
    assert!(!output.contains("private fixture"));
    assert_eq!(output.matches("unavailable").count(), 3);
    assert!(output.contains(EMAIL));
    assert_eq!(fs::read_to_string(wrong)?, "keep");
    Ok(())
}

#[cfg(unix)]
#[test]
fn linked_record_cannot_unlock_history() -> Result<()> {
    let file = Fixture::new();
    file.store()?;
    let target = file.0.with_file_name("other");
    fs::rename(&file.0, &target)?;
    std::os::unix::fs::symlink(&target, &file.0)?;
    assert_eq!(file.call(Operation::Status)?["verified"], false);
    assert!(delivery_token(&file.0, BASE).is_none());
    file.call(Operation::Forget)?;
    assert!(target.is_file());
    Ok(())
}
