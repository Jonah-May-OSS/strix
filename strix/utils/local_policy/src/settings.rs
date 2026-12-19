//! Wire format for the reporter's local settings reader and writer.
use super::*;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(FromPyObject, Serialize)]
#[pyo3(from_item_all)]
struct Field {
    section: String,
    name: String,
    aliases: Vec<String>,
    object: bool,
}

#[derive(FromPyObject, Serialize)]
#[pyo3(from_item_all)]
struct Settings {
    path: String,
    persist: bool,
    fields: Vec<Field>,
    // Redacted presence markers must be serialized as null, not omitted.
    environment: BTreeMap<String, Option<String>>,
}

#[derive(Serialize)]
struct Request {
    operation: &'static str,
    data: Settings,
}

pub fn encode<'p>(body: &Map<'p>) -> PyResult<Obj<'p>> {
    let request = Request {
        operation: "settings",
        data: body.as_any().get_item("data")?.extract()?,
    };
    let bytes = serde_json::to_vec(&request).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(body.py(), &bytes).into_any())
}

#[test]
fn wire_round_trip_preserves_alias_order_and_presence() -> PyResult<()> {
    Python::attach(|py| {
        let field = kw!(py,"section"=>"llm","name"=>"api_key","aliases"=>["PRIMARY","SECONDARY"],"object"=>false);
        let data = kw!(py,"path"=>"café/config.json","persist"=>false,"fields"=>[field],"environment"=>kw!(py,"PRIMARY"=>"","OTHER"=>py.None()));
        let body = kw!(py,"operation"=>"settings","data"=>data);
        assert!(py
            .import("json")?
            .call_method1("loads", (encode(&body)?,))?
            .eq(body)?);
        Ok(())
    })
}
