use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};

use serde::Deserializer;

mod analytics;
mod approval_history;
mod bundle;
mod completions;
mod coverage;
mod export;
mod history;
mod identity;
mod local;
mod pdf;
mod picker;
mod pricing;
mod projection;
mod publish;
mod records;
mod relay;
mod render;
mod rows;
mod sarif;
mod terminal;
mod tracker;
mod updates;
mod usage;
mod viewer_auth;
mod viewer_launch;
mod wallet_bridge;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "strix-report - offline reports from a local Strix findings array

Usage:
  strix-report view [RUN_DIRECTORY_OR_NAME]
  strix-report list [RUNS_DIRECTORY]
  strix-report search QUERY [RUNS_DIRECTORY]
  strix-report export bundle RUN_DIRECTORY -o NEW_DIRECTORY
  strix-report export FORMAT INPUT [-o OUTPUT]
  strix-report pdf INPUT [--password-stdin] -o FILE
  strix-report transcript RUN_DIRECTORY
  strix-report summary|json|markdown|csv|sarif|html INPUT [-o OUTPUT]
  strix-report ticket github|jira --help
  strix-report github INPUT FINDING_ID [--repo OWNER/REPO] [-o OUTPUT]
  strix-report jira INPUT FINDING_ID --project KEY [--site NAME.atlassian.net] [--issue-type Task] [-o OUTPUT]

INPUT is a run directory, vulnerabilities.json file or - for stdin.
Output defaults to stdout. Existing files are never overwritten.
Ticket commands preview by default. Sending requires a target and --submit SHA256.
Encrypted PDF requires STRIX_PDF_PASSWORD or --password-stdin. Use 12 or more characters.
Reports can include sensitive evidence. Use HTML for safe offline viewing.
";

struct Options {
    mode: String,
    input: PathBuf,
    output: Option<PathBuf>,
    id: String,
    project: String,
    issue_type: String,
    target: Option<String>,
    submit: Option<String>,
    password_stdin: bool,
}

impl Options {
    fn parse(args: Vec<String>) -> Result<Self> {
        let mut args = args.into_iter();
        let mode = args.next().ok_or(HELP)?;
        let mut positional = Vec::new();
        let mut output = None;
        let mut target = None;
        let mut submit = None;
        let mut password_stdin = false;
        let mut project = None;
        let mut issue_type = None;
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--password-stdin" if mode == "pdf" && !password_stdin => password_stdin = true,
                "-o" | "--output" if output.is_none() => {
                    output = Some(PathBuf::from(args.next().ok_or("missing output path")?))
                }
                "--project" if mode == "jira" && project.is_none() => {
                    project = Some(args.next().ok_or("missing Jira project")?)
                }
                "--issue-type" if mode == "jira" && issue_type.is_none() => {
                    issue_type = Some(args.next().ok_or("missing Jira issue type")?)
                }
                "--repo" | "--site"
                    if target.is_none()
                        && matches!(
                            (mode.as_str(), arg.as_str()),
                            ("github", "--repo") | ("jira", "--site")
                        ) =>
                {
                    target = Some(args.next().ok_or("missing tracker destination")?);
                }
                "--submit" if submit.is_none() && matches!(mode.as_str(), "github" | "jira") => {
                    submit = Some(args.next().ok_or("missing preview digest")?);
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
            ("summary" | "json" | "markdown" | "csv" | "sarif" | "html" | "pdf", 1)
            | ("github" | "jira", 2) => {}
            _ => return Err(HELP.into()),
        }
        if mode == "pdf" && output.is_none() {
            return Err("encrypted PDF requires -o FILE".into());
        }
        if submit.is_some() && (target.is_none() || output.is_some()) {
            return Err("submission requires a destination and no -o".into());
        }
        if password_stdin && positional[0] == "-" {
            return Err("cannot read password and findings from the same input".into());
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
            target,
            submit,
            password_stdin,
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

fn findings(source: &Path, pdf: bool) -> Result<BufReader<Box<dyn io::Read>>> {
    let path = if source.is_dir() {
        source.join("vulnerabilities.json")
    } else {
        source.to_owned()
    };
    if pdf && source.is_dir() && path.try_exists()? && !path.symlink_metadata()?.is_file() {
        return Err("expected a regular findings file".into());
    }
    let reader: Box<dyn io::Read> =
        if pdf && source.is_dir() && !path.try_exists()? && source.join("run.json").is_file() {
            Box::new(&b"[]"[..])
        } else if path == Path::new("-") {
            Box::new(io::stdin().lock())
        } else {
            Box::new(
                File::open(&path).map_err(|e| format!("cannot open {} ({e})", path.display()))?,
            )
        };
    let mut input = BufReader::with_capacity(65536, reader);
    if input.fill_buf()?.starts_with(&[0xef, 0xbb, 0xbf]) {
        input.consume(3);
    }
    Ok(input)
}

fn run(mut args: Vec<String>) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("export") if args.get(1).is_some_and(|m| m == "bundle") => {
            if args.len() != 5 || !matches!(args[3].as_str(), "-o" | "--output") || args[4] == "-" {
                return Err(HELP.into());
            }
            return bundle::write(Path::new(&args[2]), Path::new(&args[4]));
        }
        Some("history-picker") if args.len() == 1 && !io::stdin().is_terminal() => {
            return picker::run()
        }
        Some("terminal-projection") if args.len() == 1 && !io::stdin().is_terminal() => {
            return projection::stream(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("cli-identity")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return identity::run(io::stdin().lock(), io::stdout().lock());
        }
        Some("display-policy")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return local::display(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("local-policy")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return local::run(io::stdin().lock(), io::stdout().lock());
        }
        Some("wallet-bridge")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return wallet_bridge::run();
        }
        Some("update-download")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return updates::download::run(io::stdin().lock(), io::stdout().lock());
        }
        Some("update-metadata")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return updates::run(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("analytics-submit")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return analytics::run(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("private-history")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return approval_history::stream(
                io::stdin().lock(),
                BufWriter::new(io::stdout().lock()),
            );
        }
        Some("run-records") if args.len() == 1 && !io::stdin().is_terminal() => {
            return records::stream(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("terminal-stats") if args.len() == 1 && !io::stdin().is_terminal() => {
            return terminal::stats_stream(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("format-coverage" | "format-sections" | "format-terminal")
            if args.len() == 1 && !io::stdin().is_terminal() =>
        {
            let input = serde_json::from_reader(io::stdin().lock())?;
            let mut out = BufWriter::new(io::stdout().lock());
            if args[0] == "format-terminal" {
                serde_json::to_writer(&mut out, &terminal::render(&input)?)?;
            } else if args[0] == "format-coverage" {
                serde_json::to_writer_pretty(&mut out, &coverage::document(&input)?)?;
            } else {
                out.write_all(render::sections(&input).as_bytes())?;
            }
            return Ok(out.flush()?);
        }
        Some("format-sarif") if args.len() == 1 && !io::stdin().is_terminal() => {
            return sarif::serialize(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("publish-artifact")
            if args.len() == 4
                && args[3] == "--replace"
                && !io::stdin().is_terminal()
                && !io::stdout().is_terminal() =>
        {
            return publish::run(
                &args[1],
                Path::new(&args[2]),
                io::stdin().lock(),
                io::stdout().lock(),
            );
        }
        Some("format-executive") if args.len() == 1 && !io::stdin().is_terminal() => {
            let mut body = String::new();
            io::stdin().read_to_string(&mut body)?;
            return Ok(io::stdout().lock().write_all(
                render::executive(&body, time::OffsetDateTime::now_utc())?.as_bytes(),
            )?);
        }
        Some("viewer-data") if args.len() == 3 && args[1] == "summaries" => {
            return history::summaries(Path::new(&args[2]))
        }
        Some("viewer-data") if args.len() == 3 && args[1] == "names" => {
            return history::names(Path::new(&args[2]))
        }
        Some("viewer-data")
            if args.len() == 3 && matches!(args[1].as_str(), "history" | "locked") =>
        {
            let data = history::viewer_history(Path::new(&args[2]), args[1] == "locked")?;
            return Ok(serde_json::to_writer(io::stdout().lock(), &data)?);
        }
        Some("viewer-data") if args.len() == 3 => {
            return strix_viewer::saved(
                Path::new(&args[2]),
                &args[1],
                BufWriter::new(io::stdout().lock()),
            )
        }
        Some("viewer-pages") if args.len() == 1 && !io::stdin().is_terminal() => {
            return strix_viewer::pages(
                io::stdin().lock(),
                BufWriter::new(io::stdout().lock()),
                history::viewer_history,
            )
        }
        Some("viewer-auth")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return viewer_auth::stream(io::stdin().lock(), BufWriter::new(io::stdout().lock()));
        }
        Some("viewer-serve")
            if args.len() == 1 && !io::stdin().is_terminal() && !io::stdout().is_terminal() =>
        {
            return viewer_launch::run();
        }
        Some("viewer-relay") if args.len() == 1 => return relay::viewer(),
        Some("deliver") if args.len() == 3 && args[2] == "--submit" => {
            return relay::run(Path::new(&args[1]));
        }
        Some("tui-history") if args.len() == 3 && !io::stdout().is_terminal() => {
            return strix_viewer::terminal_history(
                Path::new(&args[1]),
                args[2].parse()?,
                BufWriter::new(io::stdout().lock()),
            )
        }
        Some("transcript") if args.len() == 2 => {
            return strix_viewer::replay(Path::new(&args[1]), BufWriter::new(io::stdout().lock()))
        }
        Some("view") if args.len() <= 2 => {
            return strix_viewer::serve(&history::select(args.get(1))?)
        }
        Some("list") if args.len() <= 2 => return history::list(args.get(1), ""),
        Some("search") if (2..=3).contains(&args.len()) && !args[1].trim().is_empty() => {
            return history::list(args.get(2), args[1].trim())
        }
        Some("export")
            if matches!(
                args.get(1).map(String::as_str),
                Some("summary" | "csv" | "pdf" | "html" | "json" | "markdown" | "sarif")
            ) =>
        {
            args.remove(0);
        }
        _ => {}
    }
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
    render_command(Options::parse(args)?)
}

fn render_command(options: Options) -> Result<()> {
    let pdf = options.mode == "pdf";
    let pipe = pdf && options.output.as_deref() == Some(Path::new("-"));
    if pipe && io::stdout().is_terminal() {
        return Err("redirect encrypted PDF output to a file or pipe".into());
    }
    let input = findings(&options.input, pdf)?;
    let render = |sink: &mut dyn Write| -> Result<()> {
        let mut out = BufWriter::with_capacity(65536, sink);
        let mut de = serde_json::Deserializer::from_reader(input);
        if options.mode == "pdf" {
            let password = if options.password_stdin {
                if io::stdin().is_terminal() {
                    return Err("pipe the password through standard input".into());
                }
                let mut value = String::new();
                io::stdin().take(130).read_to_string(&mut value)?;
                if value.ends_with('\n') {
                    value.pop();
                    if value.ends_with('\r') {
                        value.pop();
                    }
                }
                value
            } else {
                env::var("STRIX_PDF_PASSWORD")
                    .map_err(|_| "set STRIX_PDF_PASSWORD for encrypted export")?
            };
            let mut report = pdf::Report::new(&options.input, password)?;
            de.deserialize_seq(&mut report)?;
            de.end()?;
            report.finish(&mut out)?;
        } else if matches!(options.mode.as_str(), "github" | "jira") {
            let mut payload = Vec::new();
            de.deserialize_seq(rows::Rows {
                options: &options,
                out: &mut payload,
            })?;
            de.end()?;
            tracker::process(&options, &payload, &mut out)?;
        } else {
            de.deserialize_seq(rows::Rows {
                options: &options,
                out: &mut out,
            })?;
            de.end()?;
        }
        out.flush()?;
        Ok(())
    };
    if let Some(path) = options.output.as_ref().filter(|_| !pipe) {
        save(path, |file| render(file))
    } else {
        render(&mut io::stdout().lock())
    }
}

fn public_command(name: Option<&str>) -> bool {
    matches!(
        name,
        None | Some(
            "help"
                | "-h"
                | "--help"
                | "-V"
                | "--version"
                | "summary"
                | "json"
                | "markdown"
                | "csv"
                | "sarif"
                | "html"
                | "pdf"
                | "list"
                | "search"
                | "view"
                | "transcript"
                | "export"
                | "ticket"
                | "github"
                | "jira"
                | "format-terminal"
                | "format-coverage"
                | "format-sections"
                | "format-executive"
                | "format-sarif"
        )
    )
}

fn main() -> std::process::ExitCode {
    let mut args: Vec<_> = env::args().skip(1).collect();
    if args == ["shell-completions"] && !io::stdin().is_terminal() {
        return completions::run();
    }
    // The installed CLI always supplies this prefix. Validate before any
    // worker dispatch, even for piped stdin or an explicit nested prefix.
    if args.first().is_some_and(|arg| arg == "public-report") {
        args.remove(0);
        if !public_command(args.first().map(String::as_str)) {
            eprintln!("Unknown or private report operation. Run strix report --help.");
            return std::process::ExitCode::from(2);
        }
    }
    let result = if args.first().is_some_and(|arg| arg == "ticket") {
        args.remove(0);
        match tracker::ticket_options(args) {
            Ok(Some(opts)) => render_command(opts),
            Ok(None) => return std::process::ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("strix ticket: {err}");
                return std::process::ExitCode::from(2);
            }
        }
    } else {
        run(args)
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("strix-report: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tls_tests;
