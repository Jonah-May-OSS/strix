//! Settings schema and validation for the SDK-facing data models.
#[macro_use]
#[path = "../../../src/schema.rs"]
mod schema;
use pyo3::prelude::*;
use schema::*;

#[pyfunction]
fn _check_transport_fields<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    let transport = value.getattr("transport")?;
    for (kind, field, message) in [
        ("http", "url", "an http MCP connection requires 'url'"),
        (
            "stdio",
            "command",
            "a stdio MCP connection requires 'command'",
        ),
    ] {
        if transport.eq(kind)? && !value.getattr(field)?.is_truthy()? {
            return Err(pyo3::exceptions::PyValueError::new_err(message));
        }
    }
    Ok(value.clone())
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let s = Schema::new(
        m,
        py.import("pydantic")?.getattr("BaseModel")?,
        kwargs!(py,"extra"=>"forbid"),
    )?;

    let string = s.builtins.getattr("str")?;
    let integer = s.builtins.getattr("int")?;
    let float = s.builtins.getattr("float")?;
    let strings = s.builtins.getattr("list")?.get_item(&string)?;
    let headers = s.builtins.getattr("dict")?.get_item((&string, &string))?;
    let opt_string = s.optional(&string)?;

    m.add("DEFAULT_MAX_CONCURRENT_CALLS", 4)?;

    let model = s.model("BearerAuth")?;
    model.attrs.set_item(
        "__doc__",
        "Header-token auth, sent as ``Authorization: Bearer <token>``.",
    )?;
    model.field(
        "kind",
        &s.literal(&["bearer"])?,
        &kwargs!(py, "default" => "bearer"),
    )?;
    model.field(
        "token",
        &string,
        &kwargs!(py, "min_length" => 1, "repr" => false),
    )?;
    model.finish()?;
    let discriminator =
        s.pydantic
            .call_method("Field", (), Some(&kwargs!(py,"discriminator"=>"kind")))?;
    m.add(
        "McpAuth",
        s.typing
            .getattr("Annotated")?
            .get_item((m.getattr("BearerAuth")?, discriminator))?,
    )?;

    let model = s.model("McpConnectionConfig")?;
    model.attrs.set_item("__doc__","One MCP server the client can connect to.\n\nTwo transports are supported: streamable ``http`` (a remote endpoint) and\n``stdio`` (a local server launched as a subprocess).")?;
    model.field("name", &string, &kwargs!(py, "min_length" => 1))?;
    model.field(
        "transport",
        &s.literal(&["http", "stdio"])?,
        &kwargs!(py, "default" => "http"),
    )?;
    model.field(
        "url",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "min_length" => 1),
    )?;
    model.field(
        "auth",
        &s.optional(&m.getattr("McpAuth")?)?,
        &kwargs!(py, "default" => py.None()),
    )?;
    model.field(
        "command",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "min_length" => 1),
    )?;
    model.field(
        "args",
        &strings,
        &kwargs!(py, "default_factory" => s.builtins.getattr("list")?),
    )?;
    model.field(
        "env",
        &headers,
        &kwargs!(py, "default_factory" => s.builtins.getattr("dict")?),
    )?;
    model.field(
        "allowed_tools",
        &s.optional(&strings)?,
        &kwargs!(py, "default" => py.None()),
    )?;
    model.field(
        "active_tools",
        &strings,
        &kwargs!(py, "default_factory" => s.builtins.getattr("list")?),
    )?;
    model.field("notes", &opt_string, &kwargs!(py, "default" => py.None()))?;
    model.field(
        "http_timeout_seconds",
        &float,
        &kwargs!(py, "default" => 30.0, "gt" => 0),
    )?;
    model.field(
        "sse_read_timeout_seconds",
        &float,
        &kwargs!(py, "default" => 300.0, "gt" => 0),
    )?;
    model.field(
        "session_timeout_seconds",
        &float,
        &kwargs!(py, "default" => 60.0, "gt" => 0),
    )?;
    model.field(
        "max_concurrent_calls",
        &integer,
        &kwargs!(py, "default" => m.getattr("DEFAULT_MAX_CONCURRENT_CALLS")?, "ge" => 1),
    )?;
    let validator =
        s.pydantic
            .call_method("model_validator", (), Some(&kwargs!(py,"mode"=>"after")))?;
    model.attrs.set_item(
        "_check_transport_fields",
        validator.call1((wrap_pyfunction!(_check_transport_fields, m)?,))?,
    )?;
    model.finish()?;
    Ok(())
}
