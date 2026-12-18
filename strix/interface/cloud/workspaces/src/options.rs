use super::*;
pub(super) fn run_workspace_use(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    parser.call_method("add_argument",("workspace",),Some(&kw!(py,"metavar"=>"WORKSPACE","help"=>"Workspace number from `workspaces list`, ID, or exact name.")))?;
    let scope_mode = parser.call_method("add_mutually_exclusive_group", (), None)?;
    scope_mode.call_method("add_argument",("--scopes",),Some(&kw!(py,"nargs"=>"+","metavar"=>"SCOPE","default"=>py.None(),"help"=>"Use a custom scope set within the login-approved ceiling. Without this option, preserve the server-side scope preference.")))?;
    scope_mode.call_method("add_argument",("--scope-profile",),Some(&kw!(py,"choices"=>vec!["minimal","recommended","full"],"default"=>py.None(),"help"=>"Change to a profile within the authority approved at login.")))?;
    parser.call_method(
        "add_argument",
        ("--show-scopes",),
        Some(&kw!(py,"action"=>"store_true","help"=>"Print every granted scope.")),
    )?;
    parser.call_method(
        "add_argument",
        ("--json",),
        Some(&kw!(py,"action"=>"store_true","help"=>"Print the raw JSON response.")),
    )?;
    parser.call_method(
        "add_argument",
        ("--token",),
        Some(&kw!(py,"default"=>py.None(),"help"=>"API token override.")),
    )?;
    parser.call_method("add_argument",("--workspace-id",),Some(&kw!(py,"default"=>py.None(),"metavar"=>"ORG_ID","help"=>"Expected workspace for an override CLI token.")))?;
    parser.call_method(
        "add_argument",
        ("--app-url",),
        Some(&kw!(py,"default"=>py.None(),"metavar"=>"URL","help"=>"Platform URL override.")),
    )?;
    parser.call_method("add_argument",("--timeout",),Some(&kw!(py,"default"=>py.None(),"type"=>py.import("builtins")?.getattr("float")?,"metavar"=>"SECONDS","help"=>"Request timeout in seconds.")))?;
    Ok(())
}
