//! Read a saved viewer transcript without importing the agent runtime.
#[cfg(test)]
mod tests;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    io::{self, Write},
    path::Path,
};
use time::{
    format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime, UtcOffset,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn iso(date: OffsetDateTime) -> String {
    let utc = date.to_offset(UtcOffset::UTC);
    let mut text = utc
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]"
        ))
        .unwrap();
    if utc.microsecond() != 0 {
        text.push_str(&format!(".{:06}", utc.microsecond()));
    }
    text + "+00:00"
}

fn timestamp(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return iso(OffsetDateTime::now_utc());
    }
    let modified = raw.replacen(' ', "T", 1);
    let text = if modified.len() >= 19
        && !modified
            .get(10..)
            .unwrap_or("")
            .contains(['+', '-', 'Z', 'z'])
    {
        modified + "Z"
    } else {
        modified
    };
    OffsetDateTime::parse(&text, &Rfc3339)
        .map(iso)
        .unwrap_or_else(|_| raw.to_string())
}

fn internal(text: &str) -> bool {
    let text = text.trim_start();
    [
        "[Message from ",
        "== Inherited context from parent",
        "Your previous message ended a turn without a tool call.",
        "Your previous response ended the autonomous run without a lifecycle tool call.",
    ]
    .iter()
    .any(|p| text.starts_with(p))
        || ["[NOTICE] ", "[URGENT] ", "[CRITICAL] "].iter().any(|p| {
            text.strip_prefix(p).is_some_and(|t| {
                t.starts_with("Turn budget:") || t.starts_with("Scan cost budget:")
            })
        })
}

fn content(v: &Value) -> String {
    fn part(v: &Value) -> &str {
        v.as_str().or_else(|| v["text"].as_str()).unwrap_or("")
    }
    match v.as_array() {
        Some(a) => a.iter().map(part).collect(),
        None => part(v).into(),
    }
}

fn decode(v: Value) -> Value {
    v.as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(v)
}

fn image(v: &Value) -> Option<&str> {
    if let Some(items) = v.as_array() {
        return items.iter().find_map(image);
    }
    if matches!(
        v["type"].as_str(),
        Some("image" | "input_image" | "output_image")
    ) {
        return v["image_url"]
            .as_str()
            .filter(|url| url.starts_with("data:image/"));
    }
    None
}

fn attribution(data: &mut Value, name: &str, args: &Value) {
    if !matches!(
        name,
        "call_mcp" | "describe_mcp" | "search_mcp_tools" | "get_mcp_tool_schema"
    ) {
        return;
    }
    if let Some(connection) = args["connection"].as_str().filter(|c| !c.is_empty()) {
        data["mcp_connection"] = json!(connection);
        data["mcp_tool"] = json!(if matches!(name, "call_mcp" | "get_mcp_tool_schema") {
            args["tool"].as_str().unwrap_or("")
        } else {
            ""
        });
    }
}

// Chat rows are immutable. Keep their fixed fields inline instead of allocating
// nested JSON maps for every visible message. Tool results remain editable.
#[derive(Serialize)]
#[serde(untagged)]
enum Entry {
    Chat {
        id: String,
        agent_id: String,
        timestamp: String,
        #[serde(rename = "type")]
        kind: &'static str,
        version: u8,
        data: Message,
    },
    Tool(Value),
}

#[derive(Serialize)]
struct Message {
    role: String,
    content: String,
    metadata: Metadata,
}

#[derive(Serialize)]
struct Metadata {
    source: &'static str,
}

impl Entry {
    fn tool_mut(&mut self) -> Result<&mut Value> {
        match self {
            Self::Tool(value) => Ok(value),
            Self::Chat { .. } => Err("invalid transcript call index".into()),
        }
    }
}

// The terminal only retains its recent window. Absolute sequence numbers
// keep IDs stable across evictions and let late results update retained calls.
struct Window {
    limit: usize,
    events: VecDeque<Entry>,
    skipped: usize,
    instruction: bool,
}

// Chat events are final immediately. Only tool events can be revised by later rows.
// Keep compact encoded bytes and splice tools into their original positions at EOF.
#[derive(Default)]
struct Replay {
    window: Option<Window>,
    chat: Vec<u8>,
    tools: Vec<(usize, Value)>,
    calls: HashMap<(String, String), usize>,
    tasked: HashSet<String>,
    count: usize,
}

impl Replay {
    fn terminal(limit: usize) -> Self {
        Self {
            window: Some(Window {
                events: VecDeque::new(),
                limit: if limit == 0 { usize::MAX } else { limit },
                skipped: 0,
                instruction: false,
            }),
            ..Default::default()
        }
    }

    fn advance(&mut self) {
        if let Some(window) = &mut self.window {
            if window.events.len() == window.limit {
                if let Some(Entry::Tool(oldest)) = window.events.pop_front() {
                    self.calls.remove(&(
                        oldest["agent_id"].as_str().unwrap().into(),
                        oldest["data"]["call_id"].as_str().unwrap().into(),
                    ));
                }
                window.skipped += 1;
            }
        } else if self.count > 0 {
            self.chat.push(b',');
        }
        self.count += 1;
    }

    fn message(
        &mut self,
        agent: &str,
        at: &str,
        role: &str,
        text: &str,
        source: &'static str,
    ) -> Result<()> {
        self.advance();
        let e = Entry::Chat {
            id: format!("chat_{}", self.count),
            agent_id: agent.into(),
            timestamp: at.into(),
            kind: "chat",
            version: 0,
            data: Message {
                role: role.into(),
                content: text.into(),
                metadata: Metadata { source },
            },
        };
        if let Some(window) = &mut self.window {
            window.instruction |= source == "user_instruction";
            window.events.push_back(e);
        } else {
            serde_json::to_writer(&mut self.chat, &e)?;
        }
        Ok(())
    }

    fn ingest(&mut self, agent: &str, mut row: Value, at: &str) -> Result<()> {
        let kind = row["type"].as_str().unwrap_or("");
        let role = row["role"].as_str().unwrap_or("");
        if matches!(kind, "" | "message") && matches!(role, "assistant" | "user") {
            if role == "user" && self.tasked.insert(agent.into()) {
                return Ok(());
            }
            let text = content(&row["content"]);
            if !text.is_empty() && !(role == "user" && internal(&text)) {
                self.message(agent, at, role, &text, "sdk_session")?;
            }
            return Ok(());
        }
        if !matches!(kind, "function_call" | "function_call_output") {
            return Ok(());
        }
        let output = kind == "function_call_output";
        let id = row["call_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| row["id"].as_str())
            .unwrap_or("")
            .to_owned();
        let key = (agent.to_owned(), id.clone());
        let event = if let Some(&i) = self.calls.get(&key) {
            let e = match &mut self.window {
                Some(window) => window.events[i - window.skipped].tool_mut()?,
                None => &mut self.tools[i].1,
            };
            e["version"] = json!(e["version"].as_u64().unwrap_or_default() + 1);
            e["timestamp"] = json!(at);
            e
        } else {
            self.advance();
            let e = json!({
                "id":format!("tool_{}",self.count),"agent_id":agent,"timestamp":at,
                "type":"tool","version":0,
                "data":{"agent_id":agent,"call_id":id,"args":{},"tool_name":"tool"}
            });
            if let Some(window) = &mut self.window {
                self.calls.insert(key, self.count - 1);
                window.events.push_back(Entry::Tool(e));
                window.events.back_mut().unwrap().tool_mut()?
            } else {
                self.calls.insert(key, self.tools.len());
                self.tools.push((self.chat.len(), e));
                &mut self.tools.last_mut().unwrap().1
            }
        };
        let data = &mut event["data"];
        if output {
            let result = decode(row["output"].take());
            data["status"] = json!(if result["success"] == false {
                "failed"
            } else {
                "completed"
            });
            data["result"] = match image(&result) {
                Some(url) => json!({"type":"image","image_url":url}),
                None => result,
            };
            event["version"] = json!(event["version"].as_u64().unwrap_or_default().max(1));
        } else {
            let args = decode(row["arguments"].take());
            let name = row["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("tool");
            attribution(data, name, &args);
            data["args"] = if args.is_object() { args } else { json!({}) };
            data["tool_name"] = json!(name);
            data["status"] = json!("running");
        }
        Ok(())
    }

    fn write(self, mut out: impl Write, agents: Vec<Value>) -> Result<()> {
        if let Some(window) = self.window {
            serde_json::to_writer(
                &mut out,
                &(agents, window.events, window.skipped, window.instruction),
            )?;
            out.flush()?;
            return Ok(());
        }
        out.write_all(b"{\"agents\":")?;
        serde_json::to_writer(&mut out, &agents)?;
        out.write_all(b",\"events\":[")?;
        let mut from = 0;
        for (offset, e) in self.tools {
            out.write_all(&self.chat[from..offset])?;
            serde_json::to_writer(&mut out, &e)?;
            from = offset;
        }
        out.write_all(&self.chat[from..])?;
        out.write_all(b"]}")?;
        out.flush()?;
        Ok(())
    }
}

fn read(path: &Path) -> Result<Value> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(e.into()),
    }
}

pub fn replay(dir: &Path, out: impl Write) -> Result<()> {
    project(dir, out, Replay::default())
}

/// Private terminal snapshot. Zero requests all events for an uncapped client.
pub fn terminal_history(dir: &Path, limit: usize, out: impl Write) -> Result<()> {
    project(dir, out, Replay::terminal(limit))
}

fn project(dir: &Path, out: impl Write, mut replay: Replay) -> Result<()> {
    if !dir.is_dir() {
        return Err("expected a run directory".into());
    }
    let state = dir.join(".state");
    let graph = read(&state.join("agents.json"))?;
    let mut agents = Vec::new();
    let Some(statuses) = graph["statuses"].as_object() else {
        return replay.write(out, agents);
    };
    let now = iso(OffsetDateTime::now_utc());
    for (id, status) in statuses {
        let name = graph["names"][id].as_str().unwrap_or(id);
        let mut agent = json!({"id":id,"name":name,"status":status,"parent_id":graph["parent_of"][id],"created_at":now,"updated_at":now});
        if !graph["errors"][id].is_null() {
            agent["error_message"] = graph["errors"][id].clone();
        }
        agents.push(agent);
    }
    let run = match read(&dir.join("run.json")) {
        Err(_) if replay.window.is_some() => Value::Null,
        result => result?,
    };
    let opening = agents
        .iter()
        .find(|a| a["parent_id"].is_null())
        .and_then(|root| {
            let text = run["user_instruction"].as_str()?.trim();
            let at = run["start_time"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or(&now);
            (!text.is_empty()).then_some((root["id"].as_str()?, text, at))
        });
    if let Some((agent, text, at)) = opening {
        replay.message(agent, at, "user", text, "user_instruction")?;
    }
    let db = state.join("agents.db");
    if !statuses.is_empty() && db.try_exists()? {
        if let Err(error) = load_messages(&db, statuses, &mut replay) {
            let Some(window) = replay.window else {
                return Err(error);
            };
            // Keep agent metadata and the opening, never a partial transcript.
            replay = Replay::terminal(window.limit);
            if let Some((agent, text, at)) = opening {
                replay.message(agent, at, "user", text, "user_instruction")?;
            }
        }
    }
    replay.write(out, agents)
}

fn load_messages(
    db: &Path,
    statuses: &serde_json::Map<String, Value>,
    replay: &mut Replay,
) -> Result<()> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let mut stmt =
        conn.prepare("SELECT session_id,message_data,created_at FROM agent_messages ORDER BY id")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let Ok(agent) = row.get_ref(0)?.as_str() else {
            continue;
        };
        if !statuses.contains_key(agent) {
            continue;
        }
        let Ok(data) = row.get_ref(1)?.as_bytes() else {
            continue;
        };
        if let Ok(item @ Value::Object(_)) = serde_json::from_slice(data) {
            replay.ingest(
                agent,
                item,
                &timestamp(row.get_ref(2)?.as_str().unwrap_or("")),
            )?;
        }
    }
    Ok(())
}
