//! Markdown is untrusted. Paint text and local shapes only, never fetch external resources.
use super::{win_ansi, Report, BOLD_WIDTHS, INK, MUTED, PAPER, TEAL, WIDTH};
use pulldown_cmark::{Alignment, Event, Options, Parser, Tag, TagEnd};
use std::fmt::Write;

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub(super) enum Style {
    #[default]
    Plain,
    Bold,
    Italic,
    Both,
    Code,
}
impl Style {
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Plain => "F",
            Self::Bold => "B",
            Self::Italic => "I",
            Self::Both => "BI",
            Self::Code => "C",
        }
    }
    fn emphasis(self, bold: bool) -> Self {
        match (self, bold) {
            (Self::Plain, true) => Self::Bold,
            (Self::Plain, false) => Self::Italic,
            (Self::Italic, true) | (Self::Bold, false) => Self::Both,
            _ => self,
        }
    }
}
type Glyph = (char, Style);
type Line = Vec<Glyph>;
type Row = Vec<Vec<Line>>;
const LIGHT: &str = "0.94 0.96 0.97";
const LEFT: f32 = 52.;
const BOTTOM: f32 = 76.;

#[derive(Default)]
struct Inline {
    text: Line,
    style: Style,
    stack: Vec<Style>,
    links: Vec<(usize, String)>,
}
impl Inline {
    fn push(&mut self, s: &str, style: Style) {
        self.text.extend(s.chars().map(|c| (c, style)))
    }
    fn consume(&mut self, event: &Event<'_>) -> bool {
        match event {
            Event::Text(t) | Event::Html(t) | Event::InlineHtml(t) => self.push(t, self.style),
            Event::Code(t) => self.push(t, Style::Code),
            Event::Start(Tag::Strong | Tag::Emphasis) => {
                self.stack.push(self.style);
                self.style = self
                    .style
                    .emphasis(matches!(event, Event::Start(Tag::Strong)));
            }
            Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) => {
                self.stack.push(self.style);
                self.links.push((self.text.len(), dest_url.to_string()));
                self.style = self.style.emphasis(false);
            }
            Event::End(TagEnd::Link | TagEnd::Image) => {
                self.style = self.stack.pop().unwrap_or_default();
                if let Some((pos, url)) = self.links.pop() {
                    let label: String = self
                        .text
                        .get(pos..)
                        .unwrap_or_default()
                        .iter()
                        .map(|g| g.0)
                        .collect();
                    if !url.is_empty() && label != url {
                        if label.is_empty() {
                            self.push(&url, self.style)
                        } else {
                            self.push(&format!(" ({url})"), self.style)
                        }
                    }
                }
            }
            Event::End(TagEnd::Strong | TagEnd::Emphasis) => {
                self.style = self.stack.pop().unwrap_or_default()
            }
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
pub(super) fn plain_text(input: &str) -> String {
    let mut inline = Inline::default();
    for event in Parser::new(input) {
        inline.consume(&event);
    }
    inline.text.iter().map(|g| g.0).collect()
}

#[derive(Default)]
struct Block {
    inline: Inline,
    lists: Vec<Option<u64>>,
    marker: Option<String>,
    quote: usize,
    level: usize,
    code: bool,
}

impl Report {
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: &str) {
        writeln!(
            self.pages.last_mut().unwrap(),
            "{color} rg {x:.2} {y:.2} {w:.2} {h:.2} re f"
        )
        .unwrap();
    }
    fn room(&mut self, height: f32) {
        if self.y - height < BOTTOM {
            self.page()
        }
    }
    fn advance(&self, (c, style): Glyph, size: f32) -> f32 {
        let units = match (style, win_ansi(c)) {
            (Style::Code, Some(_)) => 600,
            (Style::Bold | Style::Both, Some(code)) => i64::from(BOLD_WIDTHS[code as usize]),
            _ => self.glyph(c).unwrap().1,
        };
        units as f32 * size / 1000.
    }
    fn wrap(&self, input: &[Glyph], size: f32, width: f32, code: bool) -> Vec<Line> {
        let mut lines = vec![];
        let mut line = vec![];
        let mut used = 0.;
        let mut word = vec![];
        for part in input.split_inclusive(|g| g.0.is_whitespace()) {
            word.clear();
            for &(c, style) in part {
                if c == '\t' && code {
                    let spaces = 4 - (line.len() + word.len()) % 4;
                    word.extend(std::iter::repeat_n((' ', style), spaces));
                } else if c.is_whitespace() {
                    word.push((' ', style))
                } else if self.glyph(c).is_some() {
                    word.push((c, style))
                } else {
                    word.extend(c.escape_unicode().map(|ch| (ch, style)))
                }
            }
            let w = word.iter().map(|&g| self.advance(g, size)).sum::<f32>();
            if !code && used > 0. && used + w > width {
                while line.last().is_some_and(|g: &Glyph| g.0 == ' ') {
                    line.pop();
                }
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                used = 0.;
            }
            for &g in &word {
                let advance = self.advance(g, size);
                if used + advance > width && !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                    used = 0.;
                }
                line.push(g);
                used += advance;
            }
        }
        if !line.is_empty() || code {
            lines.push(line);
        }
        lines
    }
    pub(super) fn paragraph(&mut self, text: &str, size: f32, color: &str) {
        self.plain_block(text, size, color, Style::Plain);
    }
    pub(super) fn heading(&mut self, title: &str) {
        self.plain_block(title, 16., INK, Style::Bold);
    }
    fn plain_block(&mut self, text: &str, size: f32, color: &str, style: Style) {
        let glyphs: Line = text.chars().map(|c| (c, style)).collect();
        for line in self.wrap(&glyphs, size, WIDTH, false) {
            self.room(0.);
            self.styled_label(LEFT, self.y, size, color, line.into_iter());
            self.y -= size * 1.43;
        }
    }
    fn paint_block(&mut self, b: &mut Block) {
        if b.inline.text.is_empty() && !b.code {
            return;
        }
        let indent = (b.lists.len().min(10) as f32) * 22. + if b.quote > 0 { 15. } else { 0. };
        let inset = if b.code { 10. } else { 0. };
        let (size, color) = if b.code {
            (9., INK)
        } else if b.quote > 0 {
            (10., MUTED)
        } else {
            match b.level {
                0 => (10., INK),
                1 => (16., INK),
                2 => (13., TEAL),
                3 => (11., INK),
                _ => (10., TEAL),
            }
        };
        let leading = if b.code { 13. } else { size * 1.45 };
        let glyphs = std::mem::take(&mut b.inline.text);
        let lines = self.wrap(&glyphs, size, WIDTH - indent - 2. * inset, b.code);
        if b.level > 0 {
            self.room(leading * lines.len() as f32 + 22.);
            self.y -= 6.;
        }
        for line in lines {
            self.room(0.);
            let x = LEFT + indent;
            if b.quote > 0 {
                self.rect(x - 14., self.y - 4., 2.5, leading, TEAL)
            }
            if b.code {
                self.rect(x, self.y - 4., WIDTH - indent, leading, LIGHT)
            }
            if let Some(marker) = b.marker.take() {
                let advance = marker
                    .chars()
                    .map(|c| self.advance((c, Style::Plain), 10.))
                    .sum::<f32>();
                self.label(x - advance - 6., self.y, 10., TEAL, &marker);
            }
            self.styled_label(x + inset, self.y, size, color, line.into_iter());
            self.y -= leading;
        }
    }

    pub(super) fn history(&mut self, entries: Vec<super::render::Revision<'_>>) {
        if entries.is_empty() {
            return;
        }
        self.room(80.);
        self.y -= 6.;
        self.plain_block("Update History", 13., TEAL, Style::Bold);
        for entry in entries {
            self.room(18. * (1 + entry.details.len().min(2)) as f32);
            self.y -= 4.;
            let mut date = entry.timestamp.trim();
            while let Some(inner) = date.strip_prefix("**").and_then(|s| s.strip_suffix("**")) {
                date = inner.trim();
            }
            let mut block = Block::default();
            block.inline.push(date, Style::Bold);
            block
                .inline
                .push(&format!(" — {}", entry.summary), Style::Plain);
            self.paint_block(&mut block);
            for (label, value) in entry.details {
                block.inline.push(&format!("{label}: "), Style::Bold);
                block.inline.push(&value, Style::Plain);
                self.paint_block(&mut block);
            }
        }
    }

    pub(super) fn markdown(&mut self, text: &str) {
        let mut block = Block::default();
        let mut events = Parser::new_ext(text, Options::ENABLE_TABLES);
        while let Some(event) = events.next() {
            if block.code {
                match event {
                    Event::Text(t) => {
                        for line in t.split_inclusive('\n') {
                            block
                                .inline
                                .push(line.trim_end_matches(['\r', '\n']), Style::Code);
                            if line.ends_with('\n') {
                                self.paint_block(&mut block)
                            }
                        }
                    }
                    Event::End(TagEnd::CodeBlock) => {
                        if !block.inline.text.is_empty() {
                            self.paint_block(&mut block)
                        }
                        block.code = false;
                        self.y -= 7.;
                    }
                    _ => {}
                }
                continue;
            }
            if block.inline.consume(&event) {
                continue;
            }
            self.paint_block(&mut block);
            match event {
                Event::Start(Tag::Heading { level, .. }) => {
                    block.level = level as usize;
                    block.inline.style = Style::Bold;
                }
                Event::End(TagEnd::Heading(_)) => {
                    block.level = 0;
                    block.inline.style = Style::Plain;
                    self.y -= 2.;
                }
                Event::Start(Tag::BlockQuote(_)) => {
                    block.quote += 1;
                    self.y -= 3.;
                }
                Event::End(TagEnd::BlockQuote(_)) => {
                    block.quote -= 1;
                    self.y -= 4.;
                }
                Event::Start(Tag::List(start)) => block.lists.push(start),
                Event::End(TagEnd::List(_)) => {
                    block.lists.pop();
                    if block.lists.is_empty() {
                        self.y -= 5.;
                    }
                }
                Event::Start(Tag::Item) => {
                    block.marker = Some(if let Some(Some(n)) = block.lists.last_mut() {
                        let marker = format!("{n}.");
                        *n = n.saturating_add(1);
                        marker
                    } else {
                        "•".into()
                    });
                }
                Event::End(TagEnd::Item) => block.marker = None,
                Event::End(TagEnd::Paragraph | TagEnd::HtmlBlock) => self.y -= 5.,
                Event::Start(Tag::CodeBlock(_)) => {
                    block.code = true;
                    self.y -= 4.;
                }
                Event::Rule => {
                    self.room(14.);
                    self.rect(LEFT, self.y + 1., WIDTH, 0.8, "0.70 0.78 0.80");
                    self.y -= 14.;
                }
                Event::Start(Tag::Table(align)) => self.table(&align, &mut events),
                _ => {}
            }
        }
        self.paint_block(&mut block);
    }

    fn table<'a>(&mut self, align: &[Alignment], events: &mut impl Iterator<Item = Event<'a>>) {
        let mut rows: Vec<Vec<Line>> = vec![];
        let mut cells = vec![];
        let mut inline = Inline::default();
        for event in events {
            if inline.consume(&event) {
                continue;
            }
            match event {
                Event::Start(Tag::TableHead) => inline.style = Style::Bold,
                Event::End(TagEnd::TableCell) => cells.push(std::mem::take(&mut inline.text)),
                Event::End(TagEnd::TableHead | TagEnd::TableRow) => {
                    rows.push(std::mem::take(&mut cells));
                    inline.style = Style::Plain;
                }
                Event::End(TagEnd::Table) => break,
                _ => {}
            }
        }
        if rows.is_empty() {
            return;
        }
        // Split wide tables into panels rather than shrink type below 9 pt.
        for start in (0..align.len()).step_by(6) {
            let end = (start + 6).min(align.len());
            let cols = &align[start..end];
            let width = WIDTH / cols.len() as f32;
            let wrap_row = |report: &Report, row: &[Line]| -> Row {
                row.iter()
                    .skip(start)
                    .take(cols.len())
                    .map(|cell| report.wrap(cell, 9., width - 14., false))
                    .collect()
            };
            let head = wrap_row(self, &rows[0]);
            let height = |row: &Row| row.iter().map(Vec::len).max().unwrap_or(0).max(1);
            let h = height(&head);
            let first = rows.get(1).map_or(0, |row| height(&wrap_row(self, row)));
            self.room(12. * (h + first.min(48usize.saturating_sub(h))) as f32 + 16.);
            self.table_row(&head, cols, 0..h, INK, PAPER);
            for (index, row) in rows.iter().skip(1).enumerate() {
                let data = wrap_row(self, row);
                let count = height(&data);
                let mut pos = 0;
                let bg = if index % 2 == 0 { LIGHT } else { PAPER };
                while pos < count {
                    let remaining = count - pos;
                    let available = ((self.y - BOTTOM - 8.) / 12.) as usize;
                    if available == 0 || (pos == 0 && remaining > available && remaining + h <= 49)
                    {
                        self.page();
                        if h <= 24 {
                            self.table_row(&head, cols, 0..h, INK, PAPER);
                        }
                    }
                    let lines = remaining.min((((self.y - BOTTOM - 8.) / 12.) as usize).max(1));
                    self.table_row(&data, cols, pos..pos + lines, bg, INK);
                    pos += lines;
                }
            }
            self.y -= 10.;
        }
    }
    fn table_row(
        &mut self,
        row: &Row,
        cols: &[Alignment],
        lines: std::ops::Range<usize>,
        bg: &str,
        fg: &str,
    ) {
        let width = WIDTH / cols.len() as f32;
        self.y -= 5.;
        self.rect(LEFT, self.y + 8., WIDTH, 4., bg);
        for i in lines {
            self.room(0.);
            self.rect(LEFT, self.y - 4., WIDTH, 12., bg);
            for (j, cell) in row.iter().enumerate() {
                let Some(line) = cell.get(i) else { continue };
                let len = line.iter().map(|&g| self.advance(g, 9.)).sum::<f32>();
                let pad = match cols[j] {
                    Alignment::Right => width - len - 7.,
                    Alignment::Center => (width - len) / 2.,
                    _ => 7.,
                };
                self.styled_label(
                    LEFT + width * j as f32 + pad,
                    self.y,
                    9.,
                    fg,
                    line.iter().copied(),
                );
            }
            self.y -= 12.;
        }
        self.rect(LEFT, self.y + 5., WIDTH, 3., bg);
        self.y -= 3.;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn report() -> Report {
        Report::new(Path::new("unused.json"), "test-pdf-layout".into()).unwrap()
    }

    #[test]
    fn markdown_uses_builtin_fonts_and_inert_links() {
        let mut doc = report();
        doc.markdown("# Title\n\n## Group\n\n### Detail\n\n*note* ***both*** `file` [ref](https://example.invalid)\n\n> Quote\n\n- First\n  - Child\n\n3. Three\n\n```text\n    x = 1\n```\n\n---");
        let page = &doc.pages[0];
        for expected in [
            "/B 16 Tf",
            "/B 13 Tf",
            "/B 11 Tf",
            "/I 10 Tf",
            "/BI 10 Tf",
            "/C 10 Tf",
            "/C 9 Tf <2020202078203D2031>",
            "<95>",
            "<332E>",
            "2.50 14.50 re f",
            "0.80 re f",
        ] {
            assert!(page.contains(expected), "missing {expected} in {page}");
        }
        assert!(!page.contains("/URI"));
        assert_eq!(
            plain_text("[ref](https://example.invalid)"),
            "ref (https://example.invalid)"
        );
    }

    #[test]
    fn repeated_headers_and_wrapped_cells_preserve_every_row() {
        let mut doc = report();
        let mut table = String::from("| Group | Qty |\n| --- | ---: |\n");
        for i in 0..100 {
            writeln!(table, "| Item {i} | {i} |").unwrap();
        }
        writeln!(table, "| {}TAIL | 101 |", "X".repeat(4000)).unwrap();
        doc.markdown(&table);
        assert!(doc.pages.len() >= 4);
        for page in &doc.pages {
            assert!(page.contains("<47726F7570>"), "missing repeated header");
        }
        let content = doc.pages.concat();
        assert_eq!(content.matches("<4974656D20").count(), 100);
        assert!(content.contains("5441494C>"));
    }

    #[test]
    fn finding_continuation_is_scoped_to_one_finding() {
        let mut doc = report();
        doc.add(&serde_json::json!({"title":"Record review","description":"line\n".repeat(105)}))
            .unwrap();
        assert!(doc.pages[1].contains("5265636F726420726576696577"));
        doc.page();
        assert!(!doc
            .pages
            .last()
            .unwrap()
            .contains("5265636F726420726576696577"));
    }
}
