use super::*;
pub(super) fn common(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    parser.call_method(
        "add_argument",
        ("--json",),
        Some(&kw!(py,"action"=>"store_true","help"=>"Print the raw JSON response.")),
    )?;
    parser.call_method(
        "add_argument",
        ("--show-scopes",),
        Some(&kw!(py,"action"=>"store_true","help"=>"Print every granted scope.")),
    )?;
    parser.call_method(
        "add_argument",
        ("--token",),
        Some(&kw!(py,"default"=>py.None(),"help"=>"API token override.")),
    )?;
    parser.call_method(
        "add_argument",
        ("--workspace-id",),
        Some(&kw!(py,"default"=>py.None(),"metavar"=>"ORG_ID")),
    )?;
    parser.call_method(
        "add_argument",
        ("--app-url",),
        Some(&kw!(py,"default"=>py.None(),"metavar"=>"URL")),
    )?;
    parser.call_method("add_argument",("--timeout",),Some(&kw!(py,"default"=>py.None(),"type"=>py.import("builtins")?.getattr("float")?,"metavar"=>"SECONDS")))?;
    Ok(())
}
pub(super) fn run_scopes_set(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    let mode = parser.call_method(
        "add_mutually_exclusive_group",
        (),
        Some(&kw!(py,"required"=>true)),
    )?;
    mode.call_method(
        "add_argument",
        ("profile",),
        Some(&kw!(py,"nargs"=>"?","choices"=>vec!["minimal","recommended","full"])),
    )?;
    mode.call_method(
        "add_argument",
        ("--scopes",),
        Some(&kw!(py,"nargs"=>"+","metavar"=>"SCOPE")),
    )?;
    Ok(())
}
