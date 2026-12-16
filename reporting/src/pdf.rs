//! Native A4 report. All PDF objects are encrypted before any bytes reach disk.
use crate::{render, Result};
use lopdf::{
    dictionary,
    encryption::crypt_filters::{Aes256CryptFilter, CryptFilter},
    Document, EncryptionState, EncryptionVersion, Object, Permissions, Stream,
};
use serde::de::{SeqAccess, Visitor};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt::{self, Write as _},
    fs,
    io::Write,
    path::Path,
    sync::Arc,
};
#[cfg(feature = "unicode-font")]
use ttf_parser::Face;

// Standard Helvetica advances in thousandths of an em, indexed by WinAnsi byte.
const WIDTHS: [u16; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
    0, 556, 0, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 0, 611, 0, 0, 222, 222,
    333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 0, 500, 667, 278, 333, 556, 556, 556, 556,
    260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556, 537, 278, 333,
    333, 365, 556, 834, 834, 834, 611, 667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667,
    278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667,
    611, 556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278, 556, 556,
    556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
];

// Standard Helvetica-Bold advances, also indexed by WinAnsi byte.
const BOLD_WIDTHS: [u16; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
    350, 556, 350, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350,
    278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 350, 500, 667, 278, 333, 556,
    556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 611,
    556, 278, 333, 333, 365, 556, 834, 834, 834, 611, 722, 722, 722, 722, 722, 722, 1000, 722, 667,
    667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722,
    722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278,
    278, 611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556,
];

fn win_ansi(c: char) -> Option<u8> {
    match c {
        ' '..='~' | '\u{a0}'..='\u{ff}' => Some(c as u8),
        _ => "€\0‚ƒ„…†‡ˆ‰Š‹Œ\0Ž\0\0‘’“”•–—˜™š›œ\0žŸ"
            .chars()
            .position(|ch| ch != '\0' && ch == c)
            .map(|i| i as u8 + 128),
    }
}

const INK: &str = "0.09 0.16 0.22";
const MUTED: &str = "0.29 0.38 0.44";
const TEAL: &str = "0.00 0.38 0.36";
const PAPER: &str = "1 1 1";
const WIDTH: f32 = 491.0;

pub struct Report {
    password: String,
    #[cfg(feature = "unicode-font")]
    face: Face<'static>,
    #[cfg(feature = "unicode-font")]
    glyphs: BTreeMap<u16, (char, i64)>,
    pages: Vec<String>,
    y: f32,
    counts: [usize; 4],
    uses_bold: bool,
    title: String,
}

fn duration(start: &str, end: &str) -> String {
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    let parse = |s: &str| {
        let s = s.trim();
        if let Ok(date) = OffsetDateTime::parse(s, &Rfc3339) {
            return Some((date, true));
        }
        OffsetDateTime::parse(&format!("{s}Z"), &Rfc3339)
            .ok()
            .map(|date| (date, false))
    };
    let (Some((a, aware)), Some((b, other))) = (parse(start), parse(end)) else {
        return "n/a".into();
    };
    if aware != other || b < a {
        return "n/a".into();
    }
    let seconds = (b - a).whole_seconds();
    let (h, m, s) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

fn badge(value: &Value) -> &'static str {
    match value
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" => "CRITICAL",
        "high" => "HIGH",
        "medium" => "MEDIUM",
        "info" | "informational" => "INFO",
        _ => "LOW",
    }
}

// Strip paired inline delimiters for plain PDF text. Never interpret HTML or
// fetch links. Limit nesting and leave unmatched markers visible.
#[derive(Default)]
struct Inline {
    text: String,
    // Indexed by UTF-8 byte offset. Plain text needs no style buffer.
    bold: Vec<bool>,
}

fn inline_text(line: &str) -> Inline {
    let mut result = Inline::default();
    parse_inline(line, 4, &mut result.text, &mut result.bold);
    result
}

fn parse_inline(line: &str, depth: u8, out: &mut String, bold: &mut Vec<bool>) {
    if depth == 0 {
        out.push_str(line);
        return;
    }
    let mut rest = line;
    while let Some(i) = rest.find(['*', '_', '`', '\\']) {
        let (prefix, tail) = rest.split_at(i);
        out.push_str(prefix);
        let marker = tail.as_bytes()[0];
        if marker == b'\\' {
            if let Some(c @ (b'*' | b'_' | b'`' | b'\\')) = tail.as_bytes().get(1) {
                out.push(*c as char);
                rest = &tail[2..];
            } else {
                out.push('\\');
                rest = &tail[1..];
            }
            continue;
        }
        let n = tail.bytes().take_while(|b| *b == marker).count();
        let (delimiter, after) = tail.split_at(n);
        rest = after;
        if n <= 3
            && (marker == b'`'
                || (!prefix.ends_with(char::is_alphanumeric)
                    && !after.starts_with(char::is_whitespace)))
        {
            // Bound searches on long lines containing many unmatched markers.
            let window = &after[..after.floor_char_boundary(2048.min(after.len()))];
            if let Some((end, _)) = window.match_indices(delimiter).find(|(pos, _)| {
                let before = &after[..*pos];
                let next = &after[*pos + n..];
                !before.is_empty()
                    && !before.ends_with(marker as char)
                    && !next.starts_with(marker as char)
                    && (marker == b'`'
                        || (!before.ends_with(char::is_whitespace)
                            && !next.starts_with(char::is_alphanumeric)))
            }) {
                let body = &after[..end];
                if marker == b'`' {
                    out.push_str(body)
                } else {
                    let start = out.len();
                    parse_inline(body, depth - 1, out, bold);
                    if n >= 2 {
                        bold.resize(out.len(), false);
                        bold[start..].fill(true);
                    }
                }
                rest = &after[end + n..];
                continue;
            }
        }
        out.push_str(delimiter);
    }
    out.push_str(rest);
}

fn unfence(code: &str) -> &str {
    let Some((first, rest)) = code.trim().split_once('\n') else {
        return code;
    };
    let n = first.bytes().take_while(|c| *c == b'`').count();
    if n >= 3 {
        if let Some((body, last)) = rest.rsplit_once('\n') {
            if last.trim() == &first[..n] {
                return body.trim_end_matches('\r');
            }
        }
    }
    code
}

impl Report {
    pub fn new(input: &Path, password: String) -> Result<Self> {
        if !(12..=127).contains(&password.len())
            || !password.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
            || password.trim().len() < 12
        {
            return Err("use 12 to 127 printable ASCII characters for STRIX_PDF_PASSWORD".into());
        }
        let mut title = "Findings report".to_owned();
        let mut overview = String::new();
        let mut record = Value::Null;
        if input.is_dir() {
            for name in ["run.json", "penetration_test_report.md"] {
                let path = input.join(name);
                if !path.try_exists()? {
                    continue;
                }
                if !path.symlink_metadata()?.is_file() {
                    return Err("expected regular report file".into());
                }
                let text = fs::read_to_string(path)?;
                if name == "run.json" {
                    record = serde_json::from_str(&text)?;
                    if let Some(name) = record["run_name"].as_str() {
                        title = name.to_owned();
                    }
                } else {
                    overview = text;
                }
            }
        }
        #[cfg(feature = "unicode-font")]
        let face = Face::parse(dejavu::sans::regular(), 0).map_err(|_| "invalid embedded font")?;
        let mut report = Self {
            password,
            #[cfg(feature = "unicode-font")]
            face,
            #[cfg(feature = "unicode-font")]
            glyphs: BTreeMap::new(),
            pages: vec![],
            y: 0.,
            counts: [0; 4],
            uses_bold: false,
            title,
        };
        report.page();
        report.y = 610.;
        for (label, key) in [
            ("Mode", "scan_mode"),
            ("Status", "status"),
            ("Started", "start_time"),
            ("Completed", "end_time"),
        ] {
            if let Some(value) = record[key].as_str().filter(|s| !s.trim().is_empty()) {
                report.paragraph(&format!("{label}: {value}"), 10., MUTED);
            }
        }
        if let (Some(start), Some(end)) =
            (record["start_time"].as_str(), record["end_time"].as_str())
        {
            report.paragraph(&format!("Duration: {}", duration(start, end)), 10., MUTED);
        }
        if let Some(targets) = record["targets_info"].as_array() {
            for target in targets.iter().filter_map(|v| v["original"].as_str()) {
                report.paragraph(&format!("Target: {target}"), 10., MUTED);
            }
        }
        if !overview.trim().is_empty() {
            report.section("Executive report", &overview);
        } else {
            for (label, key) in [
                ("Executive summary", "executive_summary"),
                ("Methodology", "methodology"),
                ("Technical analysis", "technical_analysis"),
                ("Recommendations", "recommendations"),
            ] {
                if let Some(text) = record["scan_results"][key]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                {
                    report.section(label, text);
                }
            }
        }
        Ok(report)
    }

    fn section(&mut self, label: &str, content: &str) {
        if self.y < 125. {
            self.page();
        }
        self.y -= 9.;
        self.paragraph(label, 16., TEAL);
        self.markdown(content);
    }

    fn page(&mut self) {
        self.pages.push(format!("{INK} rg 0 771 595 71 re f\n{TEAL} rg 0 768 595 3 re f\n0.82 0.86 0.88 RG 52 53 m 543 53 l S\n"));
        self.label(52., 799., 15., PAPER, "STRIX    /    Security report");
        self.label(443., 800., 10., PAPER, "CONFIDENTIAL");
        self.y = 729.;
    }

    fn glyph(&self, c: char) -> Option<(u16, i64)> {
        if let Some(code) = win_ansi(c) {
            return Some((code.into(), WIDTHS[code as usize].into()));
        }
        #[cfg(feature = "unicode-font")]
        {
            let id = self.face.glyph_index(c)?;
            let advance = self.face.glyph_hor_advance(id)? as f32;
            Some((
                id.0,
                (advance * 1000. / self.face.units_per_em() as f32).round() as i64,
            ))
        }
        #[cfg(not(feature = "unicode-font"))]
        None
    }

    fn label(&mut self, x: f32, y: f32, size: f32, color: &str, text: &str) {
        self.styled_label(x, y, size, color, text.chars().map(|c| (c, false)));
    }

    fn styled_label(
        &mut self,
        x: f32,
        y: f32,
        size: f32,
        color: &str,
        chars: impl Iterator<Item = (char, bool)>,
    ) {
        let mut page = String::new();
        write!(page, "{color} rg BT {x} {y:.2} Td ").unwrap();
        let mut previous = None;
        for (c, bold) in chars {
            let code = win_ansi(c);
            let font = match (code, bold) {
                (None, _) => "U",
                (Some(_), true) => {
                    self.uses_bold = true;
                    "B"
                }
                _ => "F",
            };
            if previous != Some(font) {
                if previous.is_some() {
                    page.push_str("> Tj ");
                }
                write!(page, "/{font} {size} Tf <").unwrap();
                previous = Some(font);
            }
            if let Some(code) = code {
                write!(page, "{code:02X}").unwrap();
            } else {
                #[cfg(feature = "unicode-font")]
                {
                    let (id, width) = self.glyph(c).unwrap();
                    self.glyphs.insert(id, (c, width));
                    write!(page, "{id:04X}").unwrap();
                }
            }
        }
        if previous.is_some() {
            page.push_str("> Tj ");
        }
        page.push_str("ET\n");
        self.pages.last_mut().unwrap().push_str(&page);
    }

    fn paragraph(&mut self, text: &str, size: f32, color: &str) {
        self.styled_paragraph(text, &[], size, color);
    }

    fn styled_paragraph(&mut self, text: &str, bold: &[bool], size: f32, color: &str) {
        let mut line = Vec::new();
        let mut width = 0.;
        let mut offset = 0;
        let mut visible = Vec::new();
        for word in text.split_inclusive(char::is_whitespace) {
            visible.clear();
            for c in word.chars() {
                let strong = bold.get(offset).copied().unwrap_or(false);
                offset += c.len_utf8();
                let c = if c.is_whitespace() { ' ' } else { c };
                if self.glyph(c).is_some() {
                    visible.push((c, strong));
                } else {
                    visible.extend(c.escape_unicode().map(|ch| (ch, strong)));
                }
            }
            let advance = |report: &Self, (c, strong): (char, bool)| {
                let units = match (strong, win_ansi(c)) {
                    (true, Some(code)) => i64::from(BOLD_WIDTHS[code as usize]),
                    _ => report.glyph(c).unwrap().1,
                };
                units as f32 * size / 1000.
            };
            let w = visible.iter().map(|&ch| advance(self, ch)).sum::<f32>();
            if width > 0. && width + w > WIDTH {
                self.flush_line(&mut line, size, color);
                width = 0.;
            }
            for &ch in &visible {
                let cw = advance(self, ch);
                if width + cw > WIDTH {
                    self.flush_line(&mut line, size, color);
                    width = 0.;
                }
                width += cw;
                line.push(ch);
            }
        }
        self.flush_line(&mut line, size, color);
    }

    fn flush_line(&mut self, line: &mut Vec<(char, bool)>, size: f32, color: &str) {
        while line.last().is_some_and(|(c, _)| c.is_whitespace()) {
            line.pop();
        }
        if !line.is_empty() {
            if self.y < 72. {
                self.page();
            }
            self.styled_label(52., self.y, size, color, line.drain(..));
            self.y -= size * 1.43;
        }
    }

    fn markdown(&mut self, text: &str) {
        let mut fence = None;
        for line in text.lines() {
            let ticks = line.chars().take_while(|c| *c == '`').count();
            if ticks >= 3 && fence.is_none_or(|n| n == ticks) {
                fence = if fence.is_none() { Some(ticks) } else { None };
                self.y -= 5.;
                continue;
            }
            if fence.is_some() {
                self.paragraph(line, 8.5, MUTED);
            } else if line.trim().is_empty() {
                self.y -= 5.;
            } else if line.starts_with('#') {
                if self.y < 120. {
                    self.page();
                }
                self.y -= 5.;
                self.paragraph(line.trim_start_matches('#').trim(), 13., TEAL);
            } else {
                let content = inline_text(line);
                self.styled_paragraph(&content.text, &content.bold, 10., INK);
            }
        }
    }

    fn add(&mut self, row: &Value) -> Result<()> {
        let level = crate::rows::bucket(row["severity"].as_str());
        self.counts[level] += 1;
        let n = self.counts.iter().sum::<usize>();
        if self.y < 335. || (n == 1 && self.pages.len() > 1) {
            self.page();
        }
        self.y -= 14.;
        let severity = badge(&row["severity"]);
        self.paragraph(&format!("FINDING {n:03}    /    {severity}"), 9., TEAL);
        self.y -= 4.;
        let markdown = match row["poc_script_code"].as_str() {
            Some(code) => render::markdown_with_code(row, unfence(code))?,
            None => render::markdown(row)?,
        };
        let (heading, body) = markdown.split_once('\n').unwrap_or((&markdown, ""));
        self.paragraph(heading.trim_start_matches("# "), 16., INK);
        let detail = body
            .lines()
            .enumerate()
            .filter(|(i, line)| {
                !((*i == 2 && line.starts_with("**Severity:**"))
                    || (*i == 3 && *line == "**Found:** unknown"))
            })
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n");
        self.markdown(&detail);
        self.y -= 12.;
        Ok(())
    }

    #[cfg(feature = "unicode-font")]
    fn font(&self, doc: &mut Document) -> lopdf::ObjectId {
        let bytes = dejavu::sans::regular();
        let file = doc.add_object(Stream::new(
            dictionary! {"Length1"=>bytes.len() as i64},
            bytes.to_vec(),
        ));
        let descriptor=doc.add_object(dictionary!{
            "Type"=>"FontDescriptor","FontName"=>"DejaVuSans","Flags"=>4,
            "FontBBox"=>vec![(-1021).into(),(-463).into(),1793.into(),1233.into()],
            "ItalicAngle"=>0,"Ascent"=>929,"Descent"=>-236,"CapHeight"=>729,"StemV"=>80,"FontFile2"=>file
        });
        let mut map=String::from("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Strix-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n");
        let mut widths = vec![];
        let glyphs: Vec<_> = self.glyphs.iter().collect();
        for chunk in glyphs.chunks(100) {
            writeln!(map, "{} beginbfchar", chunk.len()).unwrap();
            for &(id, (c, w)) in chunk {
                widths.push(Object::Integer(*id as i64));
                widths.push(Object::Array(vec![(*w).into()]));
                write!(map, "<{id:04X}> <").unwrap();
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(map, "{unit:04X}").unwrap();
                }
                map.push_str(">\n");
            }
            map.push_str("endbfchar\n");
        }
        map.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend");
        let unicode = doc.add_object(Stream::new(dictionary! {}, map.into_bytes()));
        let descendant=doc.add_object(dictionary!{
            "Type"=>"Font","Subtype"=>"CIDFontType2","BaseFont"=>"DejaVuSans","CIDToGIDMap"=>"Identity",
            "CIDSystemInfo"=>dictionary!{"Registry"=>Object::string_literal("Adobe"),"Ordering"=>Object::string_literal("Identity"),"Supplement"=>0},
            "FontDescriptor"=>descriptor,"W"=>widths
        });
        doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type0","BaseFont"=>"DejaVuSans","Encoding"=>"Identity-H","DescendantFonts"=>vec![descendant.into()],"ToUnicode"=>unicode})
    }

    pub fn finish(mut self, out: &mut impl Write) -> Result<()> {
        let n = self.pages.len();
        let total = self.counts.iter().sum::<usize>();
        let mut pages = std::mem::take(&mut self.pages).into_iter();
        self.pages.push(pages.next().unwrap());
        self.label(52., 723., 23., INK, "Findings report");
        let mut name = String::new();
        for c in self.title.chars().take(40) {
            if name.len() > 64 {
                name.push_str("...");
                break;
            }
            if c.is_whitespace() {
                name.push(' ');
            } else if self.glyph(c).is_some() {
                name.push(c);
            } else {
                write!(name, "{}", c.escape_unicode()).unwrap();
            }
        }
        if name != "Findings report" {
            self.y = 701.;
            self.paragraph(&name, 10., MUTED);
        }
        for (i, (title, count)) in ["TOTAL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
            .into_iter()
            .zip(std::iter::once(total).chain(self.counts))
            .enumerate()
        {
            let x = 52. + i as f32 * 100.;
            self.label(x, 665., 17., INK, &count.to_string());
            self.label(x, 648., 8., TEAL, title);
        }
        for i in 1..=n {
            self.label(52., 31., 8., MUTED, "STRIX     /     PRIVATE REPORT");
            self.label(452., 31., 8., MUTED, &format!("Page {i} of {n}"));
            if let Some(page) = pages.next() {
                self.pages.push(page);
            }
        }

        let mut doc = Document::with_version("1.7");
        let standard = doc.add_object(dictionary!{
            "Type"=>"Font", "Subtype"=>"Type1", "BaseFont"=>"Helvetica", "Encoding"=>"WinAnsiEncoding"
        });
        let fonts = &mut dictionary! {"F"=>standard};
        if self.uses_bold {
            let bold=doc.add_object(dictionary!{
                "Type"=>"Font","Subtype"=>"Type1","BaseFont"=>"Helvetica-Bold","Encoding"=>"WinAnsiEncoding"
            });
            fonts.set("B", bold);
        }
        #[cfg(feature = "unicode-font")]
        if !self.glyphs.is_empty() {
            fonts.set("U", self.font(&mut doc));
        }
        let pages = doc.new_object_id();
        let mut kids = vec![];
        for payload in self.pages {
            let contents = doc.add_object(Stream::new(dictionary! {}, payload.into_bytes()));
            let id =
                doc.add_object(dictionary! {"Type"=>"Page","Parent"=>pages,"Contents"=>contents});
            kids.push(id.into());
        }
        doc.objects.insert(pages,dictionary!{"Type"=>"Pages","Kids"=>kids,"Count"=>n as i64,
            "MediaBox"=>vec![0.into(),0.into(),595.into(),842.into()],"Resources"=>dictionary!{"Font"=>fonts.clone()}}.into());
        let root = doc.add_object(dictionary! {"Type"=>"Catalog","Pages"=>pages});
        doc.trailer.set("Root", root);
        let mut random = [0u8; 64];
        getrandom::fill(&mut random).map_err(|_| "PDF entropy unavailable")?;
        let id = Object::string_literal(&random[..16]);
        doc.trailer.set("ID", Object::Array(vec![id.clone(), id]));
        let owner = format!("{:02x?}", &random[16..32]);
        let filter: Arc<dyn CryptFilter> = Arc::new(Aes256CryptFilter);
        let state = EncryptionState::try_from(EncryptionVersion::V5 {
            encrypt_metadata: true,
            crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
            file_encryption_key: &random[32..],
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: &owner,
            user_password: &self.password,
            permissions: Permissions::all(),
        })?;
        doc.compress();
        doc.encrypt(&state)?;
        doc.save_to(out)?;
        Ok(())
    }
}

impl<'de> Visitor<'de> for &mut Report {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a findings array")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut rows: A) -> std::result::Result<(), A::Error> {
        while let Some(row) = rows.next_element::<Value>()? {
            if !row.is_object() {
                return Err(serde::de::Error::custom("expected finding object"));
            }
            self.add(&row).map_err(serde::de::Error::custom)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn durations_and_badges() {
        let start = "2026-01-01T00:00:00";
        assert_eq!(duration(start, "2026-01-01T01:00:00Z"), "n/a");
        assert_eq!(duration(start, "2026-01-01T01:00:05"), "1h 0m 5s");
        assert_eq!(
            duration("2026-01-01T00:00:00Z", "2026-01-01T01:05:04+01:00"),
            "5m 4s"
        );
        assert_eq!(duration(start, "2025-12-31T23:59:59"), "n/a");
        assert_eq!(duration(start, "unknown"), "n/a");
        for (value, expected) in [
            (json!("CRITICAL"), "CRITICAL"),
            (json!(" info "), "INFO"),
            (json!("informational"), "INFO"),
            (json!("<b><i></b></i>"), "LOW"),
            (json!({"severity":"critical"}), "LOW"),
            (Value::Null, "LOW"),
        ] {
            assert_eq!(badge(&value), expected);
        }
    }
    #[test]
    fn inline_markers_and_literals() {
        for (input, expected) in [
            ("**bold**", "bold"),
            ("__bold__", "bold"),
            ("*italic*", "italic"),
            ("***both***", "both"),
            ("**bold with *italic* inside**", "bold with italic inside"),
            ("*outer **bold** inner*", "outer bold inner"),
            (r"\*literal\*", "*literal*"),
            ("******", "******"),
            ("`a * < &`", "a * < &"),
            ("**2026-12-16** — Updated", "2026-12-16 — Updated"),
            (
                "Location 1: `archive/policy.json`",
                "Location 1: archive/policy.json",
            ),
            ("file_name_here", "file_name_here"),
            (
                "![alt](https://example.invalid/image.png)",
                "![alt](https://example.invalid/image.png)",
            ),
            ("<https://example.invalid>", "<https://example.invalid>"),
        ] {
            assert_eq!(inline_text(input).text, expected)
        }
    }
    #[test]
    fn history_dates_switch_back_to_regular_after_bold() -> Result<()> {
        let mut report = Report::new(Path::new("unused.json"), "fixture-password".into())?;
        report.markdown("**2026-12-16** — Reviewer updated: severity");
        assert!(report.pages[0].contains("/B 10 Tf <323032362D31322D3136> Tj /F 10 Tf"));
        let mut bytes = vec![];
        report.finish(&mut bytes)?;
        let doc = Document::load_mem_with_options(
            &bytes,
            lopdf::LoadOptions::with_password("fixture-password"),
        )?;
        let fonts = doc.get_page_fonts(doc.get_pages()[&1])?;
        assert_eq!(
            fonts[b"B".as_slice()].get(b"BaseFont")?.as_name()?,
            b"Helvetica-Bold"
        );
        Ok(())
    }

    #[test]
    fn stored_fences() {
        assert_eq!(unfence("```python\nx = 1\n```"), "x = 1");
        assert_eq!(unfence("```python\r\nx = 1\r\n```"), "x = 1");
        assert_eq!(unfence("x = 1"), "x = 1");
        assert_eq!(unfence("```\nx\n````"), "```\nx\n````");
    }
    #[test]
    fn untrusted_text_stays_in_hex_strings() -> Result<()> {
        let mut report = Report::new(Path::new("unused.json"), "fixture-password".into())?;
        let hostile = "****** <b><i></b></i> <img src='/definitely/missing.png'/>";
        report.add(
            &json!({"title":hostile,"description":hostile,"severity":"<b>","poc_script_code":null}),
        )?;
        for text in [
            "*a **b* c**",
            "**a *b** c*",
            "*outer **inner* end**",
            "__a *b__ c*",
            "***__***__",
            "__***__***",
            "<font size='999'>x</font>",
            "\0 `code` \0",
            ") /JavaScript /URI (",
        ] {
            report.markdown(text);
        }
        for len in 1..=5 {
            for mut index in 0..5usize.pow(len) {
                let text: String = (0..len)
                    .map(|_| {
                        let c = b"*_`a "[index % 5];
                        index /= 5;
                        c as char
                    })
                    .collect();
                report.markdown(&text);
            }
        }
        let page_count = report.pages.len();
        assert!(page_count > 1);
        let content = report.pages.concat();
        assert!(!content.contains(['\0', '(', ')']));
        assert!(!content.contains("/JavaScript") && !content.contains("/URI"));
        assert!(content.contains("2A2A2A2A2A2A203C623E"));
        let mut bytes = vec![];
        report.finish(&mut bytes)?;
        assert!(bytes.starts_with(b"%PDF-"));
        let doc = Document::load_mem_with_options(
            &bytes,
            lopdf::LoadOptions::with_password("fixture-password"),
        )?;
        assert_eq!(doc.get_pages().len(), page_count);
        Ok(())
    }
}
