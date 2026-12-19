use super::*;
pub(super) fn login(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    parser.call_method("add_argument",("--no-browser",),Some(&kw!(py,"action"=>"store_true","help"=>"Do not open the browser. Print the verification URL instead.")))?;
    let scope_mode = parser.call_method("add_mutually_exclusive_group", (), None)?;
    scope_mode.call_method("add_argument",("--scopes",),Some(&kw!(py,"nargs"=>"+","metavar"=>"SCOPE","default"=>py.None(),"help"=>"API scopes for the token, for example scans:read billing:write. The server always includes a minimum scope set. Without this option, an interactive picker opens after the browser step.")))?;
    scope_mode.call_method("add_argument",("--scope-profile",),Some(&kw!(py,"choices"=>vec!["minimal","recommended","full"],"default"=>py.None(),"help"=>"Scope profile to approve. Defaults to an interactive choice in a TTY.")))?;
    parser.call_method("add_argument",("--device-name",),Some(&kw!(py,"default"=>py.None(),"metavar"=>"NAME","help"=>"Privacy-safe label shown for this CLI session in the dashboard.")))?;
    parser.call_method("add_argument",("--workspace",),Some(&kw!(py,"metavar"=>"WORKSPACE","default"=>py.None(),"help"=>"Workspace that receives the token, by ID or by exact name. Without this option, an interactive picker opens when you have more than one workspace.")))?;
    Ok(())
}
pub(super) fn status(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    parser.call_method(
        "add_argument",
        ("--json",),
        Some(&kw!(py,"action"=>"store_true","help"=>"Print the session as JSON.")),
    )?;
    parser.call_method(
        "add_argument",
        ("--show-scopes",),
        Some(&kw!(py,"action"=>"store_true","help"=>"Print every granted scope.")),
    )?;
    Ok(())
}
pub(super) fn logout(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    parser.call_method(
        "add_argument",
        ("--json",),
        Some(&kw!(py,"action"=>"store_true","help"=>"Print the result as JSON.")),
    )?;
    parser.call_method("add_argument",("--local-only",),Some(&kw!(py,"action"=>"store_true","help"=>"Remove only the local token, leaving the remote session active.")))?;
    Ok(())
}
