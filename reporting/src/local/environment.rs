//! Plan child process environments from names alone. Each result corresponds
//! to an input slot. The caller retains the original key and value.
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Child {
    Wallet,
    Terminal,
    Restart,
}

fn wallet(key: &str) -> bool {
    key.starts_with("LINK_")
        || key.starts_with("MPPX_")
        || matches!(
            key,
            "ALL_PROXY"
                | "APPDATA"
                | "COLORTERM"
                | "COMSPEC"
                | "FORCE_COLOR"
                | "HOME"
                | "HTTPS_PROXY"
                | "HTTP_PROXY"
                | "LANG"
                | "LC_ALL"
                | "LC_CTYPE"
                | "LOCALAPPDATA"
                | "NO_COLOR"
                | "NO_PROXY"
                | "PATH"
                | "PATHEXT"
                | "SSL_CERT_DIR"
                | "SSL_CERT_FILE"
                | "SYSTEMROOT"
                | "TEMP"
                | "TERM"
                | "TMP"
                | "TMPDIR"
                | "USERPROFILE"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "XDG_STATE_HOME"
                | "all_proxy"
                | "http_proxy"
                | "https_proxy"
                | "no_proxy"
        )
}

fn terminal(name: &str) -> bool {
    let key = name.to_uppercase();
    !matches!(
        key.as_str(),
        "AWS_ACCESS_KEY_ID" | "STRIX_TUI_ADDR" | "STRIX_TUI_FD" | "API_KEY" | "ACCESS_KEY"
    ) && !key.ends_with("_API_KEY")
        && !key.ends_with("_ACCESS_KEY")
        && !key.split('_').any(|piece| {
            matches!(
                piece,
                "CREDENTIAL"
                    | "CREDENTIALS"
                    | "PASSWORD"
                    | "SECRET"
                    | "SECRETS"
                    | "TOKEN"
                    | "TOKENS"
            )
        })
}

fn restart(name: &str) -> Value {
    if name == "_MEIPASS2" || name.starts_with("_PYI_") {
        return Value::Null;
    }
    match name.strip_suffix("_ORIG").unwrap_or(name) {
        key @ ("LD_LIBRARY_PATH" | "DYLD_LIBRARY_PATH" | "DYLD_FRAMEWORK_PATH") => {
            if key == name {
                Value::Null
            } else {
                json!(key)
            }
        }
        _ => Value::Bool(true),
    }
}

pub(super) fn plan(child: Child, keys: &[String]) -> Value {
    Value::Array(
        keys.iter()
            .map(|key| match child {
                Child::Wallet if wallet(key) => Value::Bool(true),
                Child::Wallet => Value::Null,
                Child::Terminal if terminal(key) => Value::Bool(true),
                Child::Terminal => Value::Null,
                Child::Restart => restart(key),
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_keeps_platform_and_explicit_wallet_variables_only() {
        for key in ["HOME", "http_proxy", "LINK_KEY", "MPPX_ACCOUNT"] {
            assert!(wallet(key));
        }
        for key in [
            "STRIX_API_TOKEN",
            "OTHER_SECRET",
            "NPM_CONFIG_PREFIX",
            "UNRELATED_LINK_KEY",
        ] {
            assert!(!wallet(key));
        }
    }

    #[test]
    fn terminal_drops_credentials_and_stale_transport() {
        for key in [
            "OPENAI_API_KEY",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "VERTEXAI_CREDENTIALS",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "STRIX_TUI_TOKEN",
            "STRIX_TUI_FD",
            "STRIX_TUI_ADDR",
            "test_password",
            "SECRET",
            "API_KEY",
            "ACCESS_KEY",
            "tokens",
        ] {
            assert!(!terminal(key), "{key}");
        }
        for key in ["TERM", "LANG", "PATH", "NOTOKEN", "USERPROFILE"] {
            assert!(terminal(key), "{key}");
        }
    }

    #[test]
    fn restart_discards_bootloader_state_and_restores_original_paths() {
        for key in [
            "_MEIPASS2",
            "_PYI_APPLICATION_HOME_DIR",
            "_PYI_ARCHIVE_FILE",
            "_PYI_PARENT_PROCESS_LEVEL",
        ] {
            assert_eq!(restart(key), Value::Null);
        }
        for key in [
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
        ] {
            assert_eq!(restart(key), Value::Null);
            assert_eq!(restart(&format!("{key}_ORIG")), key);
        }
        assert_eq!(restart("OTHER_ORIG"), true);
        assert_eq!(restart("SOME_OTHER_VAR"), true);
    }
}
