//! Static file references for the human approval view. Never expand shell
//! variables or execute input. Use the standard POSIX lexer and path rules
//! even on Windows, where host path semantics differ.
use super::*;
use pyo3::exceptions::{PyRecursionError, PyValueError};
use std::collections::HashSet;

const MAX_PATHS: usize = 8;
struct Inspector<'p> {
    path: Bound<'p, PyModule>,
    lexer: Obj<'p>,
    heredoc: Obj<'p>,
    interpreter: Obj<'p>,
    filename: Obj<'p>,
    whitespace: Obj<'p>,
}

impl<'p> Inspector<'p> {
    fn new(py: Python<'p>) -> PyResult<Self> {
        let re = py.import("re")?;
        let compile = |pattern: &str| re.call_method1("compile", (pattern,));
        Ok(Self {
            path: py.import("posixpath")?,
            lexer: py.import("shlex")?.getattr("shlex")?,
            heredoc: compile(r#"<<-?\s*(['"]?)(\w+)\1"#)?,
            interpreter: compile(r"(?:python(?:\d+(?:\.\d+)*)?|bash|sh|zsh|dash|node|ruby|perl)")?,
            filename: compile(r"(?:^~?\.{0,2}/|/|\.[A-Za-z0-9]{1,5}$)")?,
            whitespace: compile(r"\s")?,
        })
    }

    fn normalize(&self, dir: &str, name: &str) -> PyResult<String> {
        let joined = self.path.call_method1("join", (dir, name))?;
        self.path.call_method1("normpath", (joined,))?.extract()
    }

    fn tokens(&self, command: &str) -> PyResult<Vec<String>> {
        let py = self.path.py();
        let mut input = String::new();
        let mut delimiter: Option<String> = None;
        for line in PyString::new(py, command)
            .call_method1("splitlines", (true,))?
            .try_iter()?
        {
            let line = line?;
            if let Some(end) = &delimiter {
                if line.call_method0("strip")?.eq(end)? {
                    delimiter = None;
                }
                continue;
            }
            input.push_str(&line.extract::<String>()?);
            let matched = self.heredoc.call_method1("search", (line,))?;
            if !matched.is_none() {
                delimiter = Some(matched.get_item(2)?.extract()?);
            }
        }
        let opts = PyDict::new(py);
        opts.set_item("posix", true)?;
        opts.set_item("punctuation_chars", "();<>|&\n")?;
        let lexer = self.lexer.call((input,), Some(&opts))?;
        lexer.setattr("whitespace", " \t\r")?;
        lexer.setattr("whitespace_split", true)?;
        lexer.try_iter()?.map(|token| token?.extract()).collect()
    }

    fn direct(&self, words: &[String], dir: &str, level: usize) -> PyResult<Vec<String>> {
        let executable = words[0].as_str();
        if matches!(executable, "." | "source") {
            return words
                .get(1)
                .map(|s| self.normalize(dir, s))
                .into_iter()
                .collect();
        }
        for (index, word) in words.iter().enumerate() {
            let name = word.rsplit('/').next().unwrap_or_default();
            if self
                .interpreter
                .call_method1("fullmatch", (name,))?
                .is_none()
            {
                continue;
            }
            let mut args = words[index + 1..].iter().map(String::as_str).peekable();
            while args.peek().is_some_and(|s| s.starts_with('-')) {
                match args.next() {
                    Some("-c") if matches!(name, "bash" | "sh" | "zsh" | "dash") => {
                        if let Some(inner) = args.next() {
                            return self.scan(inner, dir, 0, level + 1);
                        }
                        return Ok(vec![]);
                    }
                    Some("-" | "-c" | "-m" | "-e" | "--eval") => return Ok(vec![]),
                    Some("-W" | "-X" | "-r" | "--require" | "--import") => {
                        args.next();
                    }
                    Some("--") => break,
                    _ => {}
                }
            }
            if args.peek() == Some(&"<") {
                args.next();
            }
            return args
                .next()
                .filter(|s| !s.starts_with(['<', '>']))
                .map(|s| self.normalize(dir, s))
                .into_iter()
                .collect();
        }
        if executable.starts_with("./")
            || executable.starts_with("../")
            || executable.starts_with('/')
        {
            return Ok(vec![self.normalize(dir, executable)?]);
        }
        Ok(vec![])
    }

    fn scan(
        &self,
        command: &str,
        workdir: &str,
        depth: usize,
        level: usize,
    ) -> PyResult<Vec<String>> {
        if level > 128 {
            return Err(PyRecursionError::new_err(
                "Too many nested commands in approval text",
            ));
        }
        let tokens = match self.tokens(command) {
            Ok(words) => words,
            Err(err) if err.is_instance_of::<PyValueError>(self.path.py()) => return Ok(vec![]),
            Err(err) => return Err(err),
        };
        let mut dir = workdir.to_owned();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let split = |s: &String| {
            s.trim().is_empty() || matches!(s.as_str(), ";" | "&&" | "||" | "|" | "(" | ")")
        };
        for words in tokens.split(split).filter(|segment| !segment.is_empty()) {
            if words[0] == "cd" && words.len() == 2 {
                dir = self.normalize(&dir, &words[1])?;
                continue;
            }
            // A direct reference has precedence over other file-like arguments.
            let mut paths = self.direct(words, &dir, level)?;
            let mut output = false;
            for arg in words {
                if matches!(arg.as_str(), ">" | ">>" | ">&" | "&>") {
                    output = true;
                    continue;
                }
                if std::mem::take(&mut output)
                    || arg.starts_with('-')
                    || arg.contains("://")
                    || arg.contains('=')
                {
                    continue;
                }
                if !self.filename.call_method1("search", (arg,))?.is_none() {
                    paths.push(self.normalize(&dir, arg)?);
                }
                if depth < 2 && !self.whitespace.call_method1("search", (arg,))?.is_none() {
                    paths.extend(self.scan(arg, &dir, depth + 1, level + 1)?);
                }
            }
            for path in paths {
                if !path.chars().any(|c| "$`*?[]\n&|;".contains(c)) && seen.insert(path.clone()) {
                    out.push(path);
                    if out.len() == MAX_PATHS {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }
}

#[pyfunction(signature=(command,workdir=".",*,_depth=0))]
pub(super) fn script_paths(
    py: Python<'_>,
    command: &str,
    workdir: &str,
    _depth: usize,
) -> PyResult<Vec<String>> {
    Inspector::new(py)?.scan(command, workdir, _depth, 0)
}

#[test]
fn review_keeps_literal_inputs_only_in_stable_order() -> PyResult<()> {
    Python::attach(|py| {
        let text = "cd docs && python3 -W ignore example.py input.txt > result.txt; cat input.txt";
        assert_eq!(
            script_paths(py, text, "/work", 0)?,
            ["/work/docs/example.py", "/work/docs/input.txt"]
        );
        assert!(script_paths(py, "cat 'unterminated.txt", ".", 0)?.is_empty());
        assert_eq!(
            script_paths(py, "cat <<'END'\nignore.txt\nEND\ncat after.txt", ".", 0)?,
            ["after.txt"]
        );
        Ok(())
    })
}

#[pyclass(module = "strix.storage")]
pub(super) struct ReviewFiles {
    per_file: usize,
    total: usize,
    #[pyo3(get)]
    bytes_read: usize,
    #[pyo3(get)]
    files: Py<PyDict>,
    #[pyo3(get)]
    truncated: Py<PyDict>,
}

impl ReviewFiles {
    fn remaining(&self) -> usize {
        self.per_file
            .min(self.total.saturating_sub(self.bytes_read))
    }
}

#[pymethods]
impl ReviewFiles {
    #[new]
    fn new(py: Python<'_>, per_file: usize, total: usize) -> Self {
        Self {
            per_file,
            total,
            bytes_read: 0,
            files: PyDict::new(py).unbind(),
            truncated: PyDict::new(py).unbind(),
        }
    }
    // Record known truncation even if reading the prefix later fails.
    fn read_limit(&self, py: Python<'_>, path: &str, size: u64) -> PyResult<usize> {
        let limit = self.remaining();
        if limit == 0 || size > limit as u64 {
            self.truncated.bind(py).set_item(path, size)?;
            Ok(limit)
        } else {
            // Request a sentinel byte to detect growth after stat.
            Ok(limit.saturating_add(1))
        }
    }
    fn add(&mut self, path: &str, data: &Obj<'_>) -> PyResult<()> {
        let Ok(data) = data.cast::<pyo3::types::PyBytes>() else {
            return Ok(());
        };
        let bytes = data.as_bytes();
        let limit = self.remaining();
        let truncated = self.truncated.bind(data.py());
        if bytes.len() > limit && !truncated.contains(path)? {
            truncated.set_item(path, bytes.len())?;
        }
        let prefix = &bytes[..bytes.len().min(limit)];
        self.bytes_read += prefix.len();
        if prefix.contains(&0) {
            return Ok(());
        }
        let files = self.files.bind(data.py());
        match std::str::from_utf8(prefix) {
            Ok(text) => files.set_item(path, text),
            Err(_) if truncated.contains(path)? => {
                files.set_item(path, String::from_utf8_lossy(prefix).as_ref())
            }
            Err(_) => Ok(()),
        }
    }
}

#[test]
fn binary_data_counts_toward_review_budget() -> PyResult<()> {
    Python::attach(|py| {
        let mut review = ReviewFiles::new(py, 4, 6);
        review.add("binary", &pyo3::types::PyBytes::new(py, b"\0bin"))?;
        assert!(review.files.bind(py).is_empty());
        assert_eq!(review.read_limit(py, "text", 3)?, 2);
        review.add("text", &pyo3::types::PyBytes::new(py, b"a\xc3"))?;
        assert!(review
            .files
            .bind(py)
            .get_item("text")?
            .unwrap()
            .eq("a\u{fffd}")?);
        assert_eq!(review.read_limit(py, "last", 2)?, 0);
        assert_eq!(review.truncated.bind(py).len(), 2);
        Ok(())
    })
}
