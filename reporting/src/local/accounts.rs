//! Display metadata only. Identifiers, addresses, and status text stay in
//! the host. Integer references index its per-request value array.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

type Slot = Option<usize>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct User {
    id: Slot,
    password: bool,
    totp: bool,
    method: Option<String>,
    email: Slot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    id: Slot,
    status: Slot,
    failure: Slot,
}

fn flag(present: bool) -> &'static str {
    if present {
        "set"
    } else {
        "not set"
    }
}

pub(super) fn users(users: Vec<User>, checks: Vec<Check>) -> Value {
    let mut by_id = HashMap::new();
    for check in checks {
        if let Some(id) = check.id {
            // Preserve the first match in a newest-first response.
            by_id.entry(id).or_insert(check);
        }
    }
    Value::Array(
        users
            .into_iter()
            .map(|user| {
                let mfa = match user.method.as_deref() {
                    Some("totp") if user.totp => json!(["totp (secret set)"]),
                    Some("totp") => json!(["totp (missing)"]),
                    Some(method @ ("email_otp" | "magic_link")) => {
                        let address = user
                            .email
                            .map_or_else(|| json!("address missing"), Value::from);
                        json!([format!("{method}: "), address])
                    }
                    _ if user.totp => json!(["none (TOTP secret stored)"]),
                    _ => json!(["none"]),
                };
                let verification = match user.id.and_then(|id| by_id.get(&id)) {
                    None => json!(["not checked"]),
                    Some(check) => {
                        let status = check.status.map_or_else(|| json!("unknown"), Value::from);
                        match check.failure {
                            Some(failure) => json!([status, ": ", failure]),
                            None => json!([status]),
                        }
                    }
                };
                json!({"password":[flag(user.password)],"mfa":mfa,"verification":verification})
            })
            .collect(),
    )
}

pub(super) fn sections() -> Value {
    json!([
        {"title":"Attached credentials","key":"credentials","view":"chat_credentials_attached","hint":null},
        {"title":"Available saved test users","key":"available_test_users","view":"chat_credentials_test_users",
            "hint":"Attach one with `strix cloud chat credentials set CHAT_ID --test-user-ids ID`."},
        {"title":"Credentials from requested scans","key":"available_scan_credentials","view":"chat_credentials_scans",
            "hint":"Discover these with `strix cloud chat credentials CHAT_ID --scan-ids SCAN_ID`; attach them with `strix cloud chat credentials set CHAT_ID --scan-ids SCAN_ID`."}
    ])
}

pub(super) fn badges(rows: Vec<(bool, bool)>) -> Value {
    Value::Array(
        rows.into_iter()
            .map(|(password, totp)| json!({"password":flag(password),"totp":flag(totp)}))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verification_joins_only_known_identifiers_and_prefers_first() {
        let row = |id, method: &str, totp, email| User {
            id,
            password: true,
            totp,
            method: Some(method.into()),
            email,
        };
        let rows = users(
            vec![
                row(Some(1), "totp", true, None),
                row(None, "email_otp", false, Some(2)),
                row(Some(2), "magic_link", false, None),
                row(Some(3), "totp", false, None),
                row(None, "none", true, None),
            ],
            vec![
                Check {
                    id: Some(1),
                    status: Some(0),
                    failure: Some(1),
                },
                Check {
                    id: Some(1),
                    status: Some(3),
                    failure: None,
                },
                Check {
                    id: None,
                    status: Some(4),
                    failure: None,
                },
                Check {
                    id: Some(2),
                    status: None,
                    failure: None,
                },
            ],
        );
        assert_eq!(
            rows[0],
            json!({"password":["set"],"mfa":["totp (secret set)"],"verification":[0,": ",1]})
        );
        assert_eq!(rows[1]["mfa"], json!(["email_otp: ", 2]));
        assert_eq!(rows[1]["verification"], json!(["not checked"]));
        assert_eq!(rows[2]["mfa"], json!(["magic_link: ", "address missing"]));
        assert_eq!(rows[2]["verification"], json!(["unknown"]));
        assert_eq!(rows[3]["mfa"], json!(["totp (missing)"]));
        assert_eq!(rows[4]["mfa"], json!(["none (TOTP secret stored)"]));
    }
    #[test]
    fn badge_inputs_are_flags_only() {
        assert_eq!(
            badges(vec![(false, true), (true, false)]),
            json!([{"password":"not set","totp":"set"},{"password":"set","totp":"not set"}])
        );
        assert!(serde_json::from_value::<User>(json!({"password":"raw","totp":false})).is_err());
        assert!(serde_json::from_value::<User>(
            json!({"password":true,"totp":false,"secret":"raw"})
        )
        .is_err());
        assert_eq!(sections().as_array().unwrap().len(), 3);
    }
}
