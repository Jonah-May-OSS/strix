//! Classify account limits separately from transient throttling. The wording
//! rules follow the opencode (MIT) classifier. Never log the response body.
use super::*;
use std::collections::HashSet;

const ACCOUNT_TEXT: &str = concat!(
    r"insufficient[-_\s]?(?:quota|balance|credits?|funds)",
    r"|(?<!token_)quota[-_\s]?exceeded|budget exceeded|usage limit",
    r"|(?<!rate)(?<!rate[-_\s])limit exhausted|out of credits",
    r"|\bspend(?:ing)? cap\b|package has expired|plan does not yet include"
);

fn account_code(code: &str) -> bool {
    matches!(
        code.to_ascii_lowercase().as_str(),
        "insufficient_quota"
            | "insufficient_credits"
            | "insufficient_balance"
            | "usage_not_included"
            | "billing_error"
            | "billing_hard_limit_reached"
            | "billing_not_active"
            | "credit_balance_exhausted"
            | "organization_spend_limit_exceeded"
            | "project_spend_limit_exceeded"
            | "organization_usage_limit_exceeded"
            | "enforced_spend_limit_reached"
            | "exceeded_current_quota_error"
            | "creditlimitexceeded"
            | "payment_required"
            | "billing_disabled"
            | "1113"
            | "1308"
            | "1309"
            | "1310"
            | "1311"
            | "1314"
            | "1316"
            | "1317"
            | "1318"
            | "1319"
            | "1320"
            | "1321"
    )
}

fn field<'p>(value: &Obj<'p>, key: &str) -> PyResult<Obj<'p>> {
    if let Ok(d) = value.cast::<PyDict>() {
        if let Some(v) = d.get_item(key)? {
            return Ok(v);
        }
    }
    Ok(none(value.py()))
}

fn has_code(obj: &Obj<'_>, keys: &[&str], numeric_code: bool) -> PyResult<bool> {
    for key in keys {
        let v = field(obj, key)?;
        if (v.is_instance_of::<PyString>()
            || (numeric_code && *key == "code" && v.is_instance_of::<PyInt>()))
            && account_code(&v.str()?.to_string_lossy())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn body_limit(body: &Obj<'_>) -> PyResult<bool> {
    let error = field(body, "error")?;
    let response = field(body, "response")?;
    if has_code(body, &["code", "type", "error_type"], true)?
        || has_code(&error, &["code", "type", "status", "error_type"], true)?
        || has_code(&field(&error, "innererror")?, &["code"], false)?
        || has_code(&field(&error, "metadata")?, &["error_type"], false)?
        || has_code(&field(&response, "error")?, &["code"], false)?
        || has_code(&response, &["error_type"], false)?
    {
        return Ok(true);
    }
    // Google's minute and daily limits share the same status and message.
    if let Ok(details) = field(&error, "details")?.cast::<PyList>() {
        for detail in details.iter() {
            if has_code(&detail, &["reason"], false)? {
                return Ok(true);
            }
            if let Ok(violations) = field(&detail, "violations")?.cast::<PyList>() {
                for violation in violations.iter() {
                    if let Ok(id) = field(&violation, "quotaId")?.cast::<PyString>() {
                        let id = id.to_string_lossy();
                        if id.contains("PerDay") || id.contains("Daily") {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }
    Ok(false)
}

fn embedded_limit(raw: &Obj<'_>) -> PyResult<bool> {
    let Ok(text) = raw.cast::<PyString>() else {
        return body_limit(raw);
    };
    let text = text.to_string_lossy();
    let Some(start) = text.find('{') else {
        return Ok(false);
    };
    let input = &text[start..];
    // raw_decode accepts a trailing quote in the repr of a bytes response.
    let decoder = raw.py().import("json")?.call_method0("JSONDecoder")?;
    let mut candidate = std::borrow::Cow::Borrowed(input);
    loop {
        match decoder.call_method1("raw_decode", (candidate.as_ref(),)) {
            Ok(pair) => return body_limit(&pair.get_item(0)?),
            Err(e) if e.is_instance_of::<PyValueError>(raw.py()) => {
                if matches!(candidate, std::borrow::Cow::Owned(_)) || !input.contains("\\n") {
                    break;
                }
                candidate = std::borrow::Cow::Owned(input.replace("\\n", "\n"));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

#[pyfunction]
pub fn classify_provider_failure(exc: &Obj<'_>) -> PyResult<Option<&'static str>> {
    let mut seen = HashSet::new();
    let mut current = exc.clone();
    let mut status = None;
    let mut messages = Vec::new();
    let quota = Some("provider_quota");
    while !current.is_none() && seen.insert(current.as_ptr()) {
        let code = optional(&current, "status_code")?;
        if status.is_none() && code.is_instance_of::<PyInt>() {
            status = Some(code.extract::<i64>().unwrap_or(-1));
        }
        if status == Some(402) {
            return Ok(quota);
        }
        for key in ["code", "type"] {
            if let Ok(value) = optional(&current, key)?.cast::<PyString>() {
                if account_code(&value.to_string_lossy()) {
                    return Ok(quota);
                }
            }
        }
        let text = current.str()?;
        if embedded_limit(&optional(&current, "body")?)? || embedded_limit(&text)? {
            return Ok(quota);
        }
        messages.push(text);
        let cause = current.getattr("__cause__")?;
        current = if cause.is_truthy()? {
            cause
        } else {
            current.getattr("__context__")?
        };
    }
    let py = exc.py();
    let text = PyString::new(py, "\n").call_method1("join", (messages,))?;
    let re = py.import("re")?;
    let matches = |pattern: &str| {
        re.call_method1("search", (pattern, &text, re.getattr("IGNORECASE")?))?
            .is_truthy()
    };
    let limited = (matches!(status, None | Some(429)) && matches(ACCOUNT_TEXT)?)
        || (matches!(status, Some(400..=499)) && matches("credit balance is too low")?);
    Ok(limited.then_some("provider_quota"))
}

#[test]
fn account_limits_distinguish_throttling_and_handle_cycles() -> PyResult<()> {
    Python::attach(|py| {
        let error = py.import("builtins")?.getattr("Exception")?;
        let outer = error.call1(("quota exceeded",))?;
        let inner = error.call1(("token_quota_exceeded",))?;
        outer.setattr("status_code", 500)?;
        outer.setattr("__cause__", &inner)?;
        inner.setattr("__context__", &outer)?;
        assert_eq!(classify_provider_failure(&outer)?, None);
        for (period, expected) in [("PerMinute", None), ("PerDay", Some("provider_quota"))] {
            let body = r#"{"error":{"details":[{"violations":[{"quotaId":"PERIOD"}]}]}}"#
                .replace("PERIOD", period);
            inner.setattr("body", body)?;
            assert_eq!(classify_provider_failure(&outer)?, expected);
        }
        inner.setattr("body", r#"b'{\n"code": 1308}'"#)?;
        assert_eq!(classify_provider_failure(&outer)?, Some("provider_quota"));
        Ok(())
    })
}
