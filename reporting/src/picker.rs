//! Inline history selector. Only summary metadata crosses the pipe.
use crossterm::{
    cursor::{Hide, MoveToColumn, MoveUp, Show},
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute, queue,
    terminal::{self, Clear, ClearType},
};
use serde::Deserialize;
use std::io::{self, IsTerminal, Write};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Deserialize)]
struct Input {
    runs_dir: String,
    runs: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    run_name: String,
    title: String,
    target: String,
    status: String,
    started_at: String,
    findings: u64,
    resumable: bool,
}

fn relative(stamp: &str, now: OffsetDateTime) -> String {
    if stamp.is_empty() {
        return "unknown".into();
    }
    let Ok(start) = OffsetDateTime::parse(stamp, &Rfc3339)
        .or_else(|_| OffsetDateTime::parse(&format!("{stamp}Z"), &Rfc3339))
    else {
        return stamp.chars().take(16).collect();
    };
    let seconds = (now - start).whole_seconds();
    match seconds {
        ..60 => "just now".into(),
        60..3600 => format!("{} min ago", seconds / 60),
        3600..86400 => format!("{} h ago", seconds / 3600),
        86400..604800 => format!("{} d ago", seconds / 86400),
        _ => {
            let local = |dt: OffsetDateTime| {
                dt.to_offset(UtcOffset::local_offset_at(dt).unwrap_or(UtcOffset::UTC))
            };
            let date = local(start);
            let suffix = if date.year() == local(now).year() {
                format!("{:02}:{:02}", date.hour(), date.minute())
            } else {
                date.year().to_string()
            };
            format!(
                "{} {}, {suffix}",
                &date.month().to_string()[..3],
                date.day()
            )
        }
    }
}

fn fit(s: &str, width: usize) -> String {
    let mut text = String::new();
    let mut used = 0;
    for c in s.chars() {
        let c = if c.is_control() { '�' } else { c };
        let cells = c.width().unwrap_or(0);
        if used + cells > width {
            while used >= width && !text.is_empty() {
                used -= text.pop().unwrap().width().unwrap_or(0)
            }
            if width > 0 {
                text.push('…');
                used += 1
            }
            break;
        }
        text.push(c);
        used += cells;
    }
    text.push_str(&" ".repeat(width - used));
    text
}

struct Picker {
    data: Input,
    index: Vec<[String; 4]>,
    matches: Vec<usize>,
    query: String,
    cursor: usize,
    offset: usize,
    notice: String,
    status_width: usize,
    name_width: usize,
}

impl Picker {
    fn new(data: Input) -> Self {
        let index = data
            .runs
            .iter()
            .map(|r| [&r.run_name, &r.title, &r.target, &r.status].map(|s| s.to_lowercase()))
            .collect();
        let status_width = data
            .runs
            .iter()
            .map(|r| r.status.width() + if r.resumable { 0 } else { 11 })
            .max()
            .unwrap_or(0)
            .clamp(6, 32);
        let name_width = data
            .runs
            .iter()
            .map(|r| r.run_name.width())
            .max()
            .unwrap_or(0)
            .clamp(3, 40);
        Self {
            matches: (0..data.runs.len()).collect(),
            data,
            index,
            status_width,
            name_width,
            query: String::new(),
            cursor: 0,
            offset: 0,
            notice: String::new(),
        }
    }
    fn filter(&mut self) {
        self.cursor = 0;
        self.offset = 0;
        let needle = self.query.trim().to_lowercase();
        self.matches.clear();
        self.matches
            .extend(self.index.iter().enumerate().filter_map(|(i, fields)| {
                (needle.is_empty() || fields.iter().any(|field| field.contains(&needle)))
                    .then_some(i)
            }));
    }
    fn visible(&self, height: usize) -> usize {
        height
            .saturating_sub(8)
            .clamp(1, 8)
            .min(self.matches.len().max(1))
    }
    fn key(&mut self, k: KeyEvent, height: usize) -> Action {
        self.notice.clear();
        let last = self.matches.len().saturating_sub(1);
        let page = self.visible(height);
        match k.code {
            KeyCode::Char('c' | 'C') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                return Action::Cancel
            }
            KeyCode::Esc if self.query.is_empty() => return Action::Cancel,
            KeyCode::Esc => {
                self.query.clear();
                self.filter()
            }
            KeyCode::Enter => {
                if let Some(&i) = self.matches.get(self.cursor) {
                    let row = &self.data.runs[i];
                    if row.resumable {
                        return Action::Select(i);
                    }
                    self.notice =
                        format!("{} has no saved agent state to resume from", row.run_name);
                }
            }
            KeyCode::Backspace => {
                self.query.pop();
                self.filter()
            }
            KeyCode::Char(c)
                if !c.is_control()
                    && !k
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.query.push(c);
                self.filter()
            }
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = last,
            KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down => self.cursor = (self.cursor + 1).min(last),
            KeyCode::PageUp => self.cursor = self.cursor.saturating_sub(page),
            KeyCode::PageDown => self.cursor = (self.cursor + page).min(last),
            _ => (),
        }
        Action::Continue
    }
    fn lines(&mut self, width: usize, height: usize, now: OffsetDateTime) -> Vec<String> {
        let visible = self.visible(height);
        self.offset = self
            .offset
            .min(self.cursor)
            .max((self.cursor + 1).saturating_sub(visible))
            .min(self.matches.len().saturating_sub(visible));
        let end = (self.offset + visible).min(self.matches.len());
        let width = width.saturating_sub(1);
        let space = width.saturating_sub(35 + self.status_width);
        let name = self.name_width.min(space.saturating_sub(24).max(8));
        let remaining = space.saturating_sub(name).max(24);
        let widths = [
            14,
            remaining / 2,
            remaining - remaining / 2,
            self.status_width,
            8,
            name,
        ];
        let cells = |fields: [&str; 6]| {
            fields
                .into_iter()
                .zip(widths)
                .map(|(s, w)| fit(s, w))
                .collect::<Vec<_>>()
                .join("  ")
        };
        let mut title = format!(
            " Resume a run   {} runs in ./{}",
            self.data.runs.len(),
            self.data.runs_dir
        );
        if !self.query.is_empty() {
            title.push_str(&format!("   search: {}", self.query))
        }
        let mut lines = vec![
            title,
            String::new(),
            format!(
                "   {}",
                cells(["started", "title", "target", "status", "findings", "run"])
            ),
        ];
        if self.matches.is_empty() {
            lines.push(format!("   no runs match '{}'", self.query))
        }
        if self.offset > 0 {
            lines.push(format!("   … {} more above", self.offset))
        }
        for pos in self.offset..end {
            let r = &self.data.runs[self.matches[pos]];
            let marker = if pos == self.cursor { " ❯ " } else { "   " };
            let status = if r.resumable {
                r.status.clone()
            } else {
                format!("{} · no state", r.status)
            };
            let values = cells([
                &relative(&r.started_at, now),
                &r.title,
                &r.target,
                &status,
                &r.findings.to_string(),
                &r.run_name,
            ]);
            lines.push(format!("{marker}{values}"))
        }
        if end < self.matches.len() {
            lines.push(format!("   … {} more below", self.matches.len() - end))
        }
        lines.push(String::new());
        lines.push(if self.notice.is_empty() {
            " ↑↓ move   enter resume   type to search   esc cancel".into()
        } else {
            format!(" {}", self.notice)
        });
        if lines.len() >= height {
            let active = lines.iter().position(|l| l.starts_with(" ❯ ")).unwrap_or(3);
            lines = vec![lines[active].clone()];
            if height > 2 {
                lines.push(self.notice.clone())
            }
        }
        lines
            .into_iter()
            .map(|s| fit(&s, width).trim_end().to_owned())
            .collect()
    }
}

#[derive(Debug, PartialEq)]
enum Action {
    Continue,
    Cancel,
    Select(usize),
}

struct Screen<W: Write> {
    out: W,
    drawn: u16,
}
impl<W: Write> Screen<W> {
    fn clear(&mut self) -> io::Result<()> {
        if self.drawn > 0 {
            queue!(
                self.out,
                MoveUp(self.drawn),
                MoveToColumn(0),
                Clear(ClearType::FromCursorDown)
            )?;
            self.drawn = 0;
        }
        Ok(())
    }
    fn draw(&mut self, lines: &[String]) -> io::Result<()> {
        self.clear()?;
        for line in lines {
            if line.starts_with(" ❯ ") && std::env::var_os("NO_COLOR").is_none() {
                write!(self.out, "\x1b[1;32m{line}\x1b[0m\r\n")?;
            } else {
                write!(self.out, "{line}\r\n")?
            }
            self.drawn += 1;
        }
        self.out.flush()
    }
}
impl<W: Write> Drop for Screen<W> {
    fn drop(&mut self) {
        let _ = self.clear();
        let _ = execute!(self.out, Show);
    }
}
struct RawMode;
impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

fn interact(mut picker: Picker) -> io::Result<Option<usize>> {
    #[cfg(unix)]
    let interrupted = {
        use std::sync::{atomic::AtomicBool, Arc};
        let flag = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGINT, flag.clone())?;
        flag
    };
    terminal::enable_raw_mode()?;
    let _raw = RawMode;
    let mut screen = Screen {
        out: io::stdout().lock(),
        drawn: 0,
    };
    execute!(screen.out, Hide)?;
    loop {
        let (w, h) = terminal::size()?;
        screen.draw(&picker.lines(w.into(), h.into(), OffsetDateTime::now_utc()))?;
        #[cfg(unix)]
        loop {
            if interrupted.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(None);
            }
            if event::poll(std::time::Duration::from_millis(100))? {
                break;
            }
        }
        match event::read() {
            Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => match picker.key(k, h.into()) {
                Action::Select(i) => return Ok(Some(i)),
                Action::Cancel => return Ok(None),
                Action::Continue => (),
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(None),
            Err(e) => return Err(e),
            _ => (),
        }
    }
}

pub fn run() -> crate::Result<()> {
    if !io::stdout().is_terminal() || io::stderr().is_terminal() {
        return Err("picker requires terminal output and a private result pipe".into());
    }
    let input = serde_json::from_reader(io::stdin().lock())?;
    let selected = interact(Picker::new(input))?;
    serde_json::to_writer(io::stderr().lock(), &selected)?;
    Ok(())
}

#[cfg(test)]
mod tests;
