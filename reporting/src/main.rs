use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};

use serde::Deserializer;

mod export;
mod render;
mod rows;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "strix-report - offline reports from a local Strix findings array

Usage:
  strix-report summary|json|markdown|csv|sarif|html INPUT [-o OUTPUT]
  strix-report github INPUT FINDING_ID [-o OUTPUT]
  strix-report jira INPUT FINDING_ID --project KEY [--issue-type Task] [-o OUTPUT]

INPUT is a run directory, vulnerabilities.json file or - for stdin.
Output defaults to stdout. Existing files are never overwritten.
Ticket commands only produce JSON request bodies. Nothing is sent.
Reports can include sensitive evidence. Use HTML for safe offline viewing.
";

struct Options {
    mode: String,
    input: PathBuf,
    output: Option<PathBuf>,
    id: String,
    project: String,
    issue_type: String,
}

impl Options {
    fn parse(args: Vec<String>) -> Result<Self> {
        let mut args = args.into_iter();
        let mode = args.next().ok_or(HELP)?;
        let mut positional = Vec::new();
        let mut output = None;
        let mut project = None;
        let mut issue_type = None;
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-o" | "--output" if output.is_none() => {
                    output = Some(PathBuf::from(args.next().ok_or("missing output path")?))
                }
                "--project" if mode == "jira" && project.is_none() => {
                    project = Some(args.next().ok_or("missing Jira project")?)
                }
                "--issue-type" if mode == "jira" && issue_type.is_none() => {
                    issue_type = Some(args.next().ok_or("missing Jira issue type")?)
                }
                "--" => {
                    positional.extend(args);
                    break;
                }
                flag if flag.starts_with('-') && flag != "-" => {
                    return Err(format!("invalid or repeated option {flag}").into())
                }
                _ => positional.push(arg),
            }
        }
        match (mode.as_str(), positional.len()) {
            ("summary" | "json" | "markdown" | "csv" | "sarif" | "html", 1)
            | ("github" | "jira", 2) => {}
            _ => return Err(HELP.into()),
        }
        let id = positional.get(1).cloned().unwrap_or_default();
        if positional.len() == 2 && id.trim().is_empty() {
            return Err("empty finding ID".into());
        }
        let project = project.unwrap_or_default();
        let issue_type = issue_type.unwrap_or_else(|| "Task".into());
        if mode == "jira"
            && (!project.starts_with(|c: char| c.is_ascii_uppercase())
                || !project
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || issue_type.trim().is_empty())
        {
            return Err("Jira requires --project KEY and a nonempty issue type".into());
        }
        Ok(Self {
            mode,
            input: PathBuf::from(&positional[0]),
            output,
            id,
            project,
            issue_type,
        })
    }
}

// Link a fully written sibling into place without replacing an existing file.
// If parsing or writing fails, no incomplete report appears at the requested path.
fn save(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let tmp = path.with_file_name(format!(".strix-report-{}.tmp", std::process::id()));
    if tmp == path || path.try_exists()? {
        return Err(format!("refusing to overwrite {}", path.display()).into());
    }
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open.open(&tmp)?;
    let result = write(&mut file).and_then(|_| Ok(file.sync_all()?));
    drop(file);
    let result = result.and_then(|_| Ok(fs::hard_link(&tmp, path)?));
    fs::remove_file(&tmp)?;
    result
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-h" | "--help" | "help") => {
            print!("{HELP}");
            return Ok(());
        }
        Some("--version" | "-V") => {
            println!("strix-report {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    let options = Options::parse(args)?;
    let path = if options.input.is_dir() {
        options.input.join("vulnerabilities.json")
    } else {
        options.input.clone()
    };
    let reader: Box<dyn io::Read> = if path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(&path).map_err(|e| format!("cannot open {} ({e})", path.display()))?)
    };
    let mut input = BufReader::with_capacity(65536, reader);
    if input.fill_buf()?.starts_with(&[0xef, 0xbb, 0xbf]) {
        input.consume(3);
    }
    let render = |sink: &mut dyn Write| -> Result<()> {
        let mut out = BufWriter::with_capacity(65536, sink);
        let mut de = serde_json::Deserializer::from_reader(input);
        de.deserialize_seq(rows::Rows {
            options: &options,
            out: &mut out,
        })?;
        de.end()?;
        out.flush()?;
        Ok(())
    };
    if let Some(path) = &options.output {
        save(path, |file| render(file))
    } else {
        render(&mut io::stdout().lock())
    }
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("strix-report: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
