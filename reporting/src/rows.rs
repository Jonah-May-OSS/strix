use serde::de::{self, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt;
use std::io::Write;

use crate::{export, render, Options};

// Serde also accepts tuples for derived structs. Force a JSON object for
// every row, including the paths that skip unneeded keys while streaming.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Map<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Map<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a finding object")
            }
            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        de.deserialize_map(Map(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
struct Severity {
    #[serde(default)]
    severity: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Ticket {
    pub id: Option<String>,
    pub title: Value,
    pub severity: Value,
    pub cvss: Value,
    pub description: Value,
    pub impact: Value,
    pub remediation_steps: Value,
}

pub struct Rows<'a, W> {
    pub options: &'a Options,
    pub out: W,
}

impl<'de, W: Write> Visitor<'de> for Rows<'_, W> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an array of finding objects")
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut rows: A) -> Result<(), A::Error> {
        let out = &mut self.out;
        if self.options.mode.as_str() == "summary" {
            let mut n = [0u64; 4];
            while let Some(Object(row)) = rows.next_element::<Object<Severity>>()? {
                let index = bucket(row.severity.as_deref());
                n[index] += 1;
            }
            let mut counts = json!({"critical":n[0],"high":n[1],"medium":n[2],"low":n[3]});
            counts.sort_all_objects();
            return serde_json::to_writer(out, &counts).map_err(de::Error::custom);
        }
        if matches!(self.options.mode.as_str(), "github" | "jira") {
            // Keep scanning after the first match so a duplicate ID fails closed.
            let mut selected = None;
            while let Some(Object(ticket)) = rows.next_element::<Object<Ticket>>()? {
                if ticket.id.as_deref() == Some(self.options.id.as_str())
                    && selected.replace(ticket).is_some()
                {
                    return Err(de::Error::custom("duplicate finding ID"));
                }
            }
            let row = selected.ok_or_else(|| de::Error::custom("unknown finding ID"))?;
            let mut payload = render::ticket(&row, self.options).map_err(de::Error::custom)?;
            payload.sort_all_objects();
            return serde_json::to_writer(out, &payload).map_err(de::Error::custom);
        }
        let mode = self.options.mode.as_str();
        let mut first = true;
        export::begin(mode, out).map_err(de::Error::custom)?;
        let mut counts = [0u64; 4];
        while let Some(mut row) = rows.next_element::<Value>()? {
            if !row.is_object() {
                return Err(de::Error::custom("expected a finding object"));
            }
            // Transcript replay enables preserve_order across the dependency graph.
            // Keep normalized exports deterministic without reordering transcript events.
            if mode == "json" {
                row.sort_all_objects();
            }
            let severity = bucket(row["severity"].as_str());
            counts[severity] += 1;
            export::record(mode, out, &row, first, severity).map_err(de::Error::custom)?;
            first = false;
        }
        export::finish(mode, out, counts).map_err(de::Error::custom)
    }
}

pub(crate) fn bucket(value: Option<&str>) -> usize {
    match value.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        _ => 3,
    }
}
