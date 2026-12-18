//! Saved document selection after the host authorizes and resolves the run.
//! The wire format cannot select history, runtime state or arbitrary filenames.
use super::Query;
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserQuery {
    pub root: PathBuf,
    pub path: String,
    pub page: Option<String>,
    pub selected: Option<String>,
    pub viewer: Option<String>,
    pub previous: Option<String>,
}

pub(super) fn number(text: &str) -> Option<usize> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

impl BrowserQuery {
    pub fn resolve(self) -> Result<Query, u16> {
        let mut q = Query {
            root: self.root,
            conditional: true,
            previous: self.previous,
            page: None,
            selected: None,
            kind: None,
        };
        let kind = match self.path.as_str() {
            "/api/findings" => {
                q.page = Some(number(self.page.as_deref().unwrap_or("1")).ok_or(400u16)?);
                q.selected = self.selected;
                "findings"
            }
            "/api/run" if self.viewer.as_deref() == Some("1") => "viewer",
            "/api/run" => "run",
            "/api/report" => "report",
            "/api/vulnerabilities" => "vulnerabilities",
            _ => return Err(404),
        };
        q.kind = Some(kind.into());
        Ok(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_report_documents_are_addressable() {
        let route = |path: &str| -> BrowserQuery {
            serde_json::from_value(json!({"root":"fixture","path":path,"viewer":"1","page":"2","selected":"a","previous":"etag"})).unwrap()
        };
        for path in [
            "/api/locked",
            "/api/history",
            "/api/runs",
            "/api/transcript",
            "/api/runtime",
            "/api/../run.json",
        ] {
            assert_eq!(route(path).resolve().err(), Some(404));
        }
        for (path, kind) in [
            ("/api/run", "viewer"),
            ("/api/report", "report"),
            ("/api/vulnerabilities", "vulnerabilities"),
        ] {
            let q = route(path).resolve().unwrap();
            assert_eq!(q.kind.as_deref(), Some(kind));
            assert!(q.page.is_none() && q.selected.is_none() && q.conditional);
            assert_eq!(q.previous.as_deref(), Some("etag"));
        }
        let q = route("/api/findings").resolve().unwrap();
        assert_eq!(q.page, Some(2));
        assert_eq!(q.selected.as_deref(), Some("a"));
        let mut page = route("/api/findings");
        page.page = None;
        assert_eq!(page.resolve().unwrap().page, Some(1));
        let mut run = route("/api/run");
        run.viewer = None;
        assert_eq!(run.resolve().unwrap().kind.as_deref(), Some("run"));
    }

    #[test]
    fn decimal_page_range_matches_all_hosts() {
        for s in ["-1", "+1", "", "１２", "1234567890", "abc", " 2"] {
            assert_eq!(number(s), None);
        }
        assert_eq!(number("000"), Some(0));
        assert_eq!(number("999999999"), Some(999999999));
    }
}
