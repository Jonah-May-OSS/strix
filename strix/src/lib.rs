//! Apply the package default before any provider SDK is imported.
use pyo3::prelude::*;

#[pymodule(gil_used = true)]
fn strix(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // Keep LiteLLM from loading local dotenv files unless explicitly configured.
    m.py()
        .import("os")?
        .getattr("environ")?
        .call_method1("setdefault", ("LITELLM_MODE", "PRODUCTION"))?;
    Ok(())
}
