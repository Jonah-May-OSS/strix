use super::*;
pub(super) fn login(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    parser.call_method("add_argument",("provider",),Some(&kw!(py,"nargs"=>"?","default"=>"chatgpt","help"=>"Model provider to sign in with (default: chatgpt).")))?;
    parser.call_method("add_argument",("--manual",),Some(&kw!(py,"action"=>"store_true","help"=>"Skip the local callback server and paste the redirect URL by hand.")))?;
    Ok(())
}
