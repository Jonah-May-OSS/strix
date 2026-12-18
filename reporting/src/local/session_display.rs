//! Human account status. The worker receives counts and presence flags only.
//! Literal fragments and local field references are deliberately distinct.
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
enum View {
    Login,
    Whoami,
    Session,
    Scopes,
    Updated,
    Workspace,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Display {
    view: View,
    show: bool,
    external: bool,
    granted: usize,
    ceiling: usize,
    email: bool,
    organization: bool,
    expires: bool,
    platform: bool,
}

fn field(name: &str) -> Value {
    json!({"field":name})
}

impl Display {
    pub(super) fn lines(&self) -> Value {
        use View::*;
        let mut lines = Vec::new();
        let count = self.granted;
        let summary = format!(
            " · {count} scope{} granted",
            if count == 1 { "" } else { "s" }
        );
        let profile = field("profile");
        let scopes = field("scopes");
        let workspace = field("organization");
        match self.view {
            Login => {
                lines.push(json!([]));
                lines.push(json!([["green", "✓ Signed in to the Strix platform."]]));
                if self.email {
                    lines.push(json!([["", "  Account:   "], ["bold", field("email")]]));
                }
                if self.organization {
                    lines.push(json!([["", "  Workspace: "], ["bold", workspace]]));
                }
                if count > 0 {
                    lines.push(json!([
                        ["", "  Access:    "],
                        ["dim", profile],
                        ["dim", summary]
                    ]));
                }
                lines.push(json!([
                    ["", "  Token:     stored in "],
                    ["dim", field("path")]
                ]));
                lines.push(json!([]));
                lines.push(json!([["dim","The managed platform is ready. Run `strix cloud` to list the commands. See https://docs.app.strix.ai for the API reference."]]));
            }
            Whoami => {
                lines.push(json!([
                    ["green", "Signed in"],
                    ["", " as "],
                    ["bold", field("email")]
                ]));
                if self.organization {
                    lines.push(json!([["", "  Workspace: "], ["", workspace]]));
                }
                if self.expires {
                    lines.push(json!([["", "  Token expires: "], ["", field("expires")]]));
                }
                if self.platform {
                    lines.push(json!([["", "  Platform: "], ["", field("platform")]]));
                }
                if count > 0 {
                    lines.push(if self.show {
                        json!([["", "  Scopes: "], ["", scopes]])
                    } else {
                        json!([["", "  Access: "], ["", profile], ["", summary]])
                    });
                }
            }
            Workspace => {
                lines.push(json!([
                    ["green", "✓ Switched to workspace "],
                    ["bold green", workspace],
                    ["green", "."]
                ]));
                if count > 0 {
                    lines.push(if self.show {
                        json!([["", "  Scopes: "], ["dim", scopes]])
                    } else {
                        json!([["", "  Access: "], ["dim", profile], ["dim", summary]])
                    });
                }
                lines.push(if self.external {
                    json!([
                        ["", "  Token:  "],
                        ["dim", "override used for this command only; not stored"]
                    ])
                } else {
                    json!([["", "  Token:  stored in "], ["dim", field("path")]])
                });
            }
            Updated => {
                lines.push(json!([
                    ["green", "✓ CLI access updated."],
                    ["", " "],
                    ["", profile],
                    ["", summary]
                ]));
                if self.show {
                    lines.push(json!([["", "  Scopes: "], ["dim", scopes]]));
                }
            }
            Session | Scopes => {
                if self.view == Session {
                    lines.push(json!([
                        ["green", "Active CLI session"],
                        ["", " on "],
                        ["bold", field("device")]
                    ]));
                    lines.push(json!([["", "  Workspace: "], ["", field("id")]]));
                }
                lines.push(json!([
                    ["", "  Access: "],
                    ["", profile],
                    ["", summary],
                    ["", format!(" · {} maximum", self.ceiling)]
                ]));
                if self.show || self.view == Scopes {
                    lines.push(json!([["", "  Granted: "], ["dim", scopes]]));
                    lines.push(json!([["", "  Ceiling: "], ["dim", field("ceiling")]]));
                }
            }
        }
        Value::Array(lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan(view: View, show: bool, granted: usize) -> String {
        Display {
            view,
            show,
            granted,
            external: true,
            ceiling: 7,
            email: false,
            organization: true,
            expires: false,
            platform: false,
        }
        .lines()
        .to_string()
    }
    #[test]
    fn scope_details_are_opt_in_and_counts_are_grammatical() {
        for view in [View::Whoami, View::Workspace, View::Updated, View::Session] {
            let summary = plan(view, false, 1);
            assert!(
                summary.contains("1 scope granted") && !summary.contains("\"field\":\"scopes\"")
            );
            assert!(plan(view, true, 2).contains("\"field\":\"scopes\""));
        }
        let scopes = plan(View::Scopes, false, 2);
        assert!(scopes.contains("2 scopes granted") && scopes.contains("7 maximum"));
        assert!(!scopes.contains("Workspace") && scopes.contains("Ceiling"));
    }
    #[test]
    fn omit_unused_personal_fields_and_storage_paths() {
        let workspace = plan(View::Workspace, false, 0);
        assert!(
            workspace.contains("override")
                && !workspace.contains("path")
                && !workspace.contains("Access")
        );
        let login = plan(View::Login, false, 0);
        assert!(!login.contains("Account") && login.contains("Workspace"));
        assert!(!plan(View::Whoami, false, 0).contains("expires"));
    }
}
