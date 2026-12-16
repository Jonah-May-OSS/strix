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
    title: String,
    overview: String,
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
                    let record: Value = serde_json::from_str(&text)?;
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
            title,
            overview,
        };
        report.page();
        report.y = 610.;
        let overview = std::mem::take(&mut report.overview);
        if !overview.trim().is_empty() {
            report.paragraph("Executive report", 16., TEAL);
            report.markdown(&overview);
        }
        Ok(report)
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
        let mut page = String::new();
        write!(page, "{color} rg BT {x} {y:.2} Td ").unwrap();
        let mut previous = None;
        for c in text.chars() {
            let code = win_ansi(c);
            let basic = code.is_some();
            if previous != Some(basic) {
                if previous.is_some() {
                    page.push_str("> Tj ");
                }
                let font = if basic { "F" } else { "U" };
                write!(page, "/{font} {size} Tf <").unwrap();
                previous = Some(basic);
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
        let mut line = String::new();
        let mut width = 0.;
        let leading = size * 1.43;
        for word in text.split_inclusive(char::is_whitespace) {
            let mut visible = String::new();
            for c in word.chars() {
                if c.is_whitespace() {
                    visible.push(' ');
                } else if self.glyph(c).is_some() {
                    visible.push(c);
                } else {
                    write!(visible, "{}", c.escape_unicode()).unwrap();
                }
            }
            let w = visible
                .chars()
                .map(|c| self.glyph(c).unwrap().1)
                .sum::<i64>() as f32
                * size
                / 1000.;
            if width > 0. && width + w > WIDTH {
                if self.y < 72. {
                    self.page();
                }
                self.label(52., self.y, size, color, line.trim_end());
                self.y -= leading;
                line.clear();
                width = 0.;
            }
            for c in visible.chars() {
                let cw = self.glyph(c).unwrap().1 as f32 * size / 1000.;
                if width + cw > WIDTH {
                    if self.y < 72. {
                        self.page();
                    }
                    self.label(52., self.y, size, color, &line);
                    self.y -= leading;
                    line.clear();
                    width = 0.;
                }
                width += cw;
                line.push(c);
            }
        }
        if !line.trim().is_empty() {
            if self.y < 72. {
                self.page();
            }
            self.label(52., self.y, size, color, line.trim_end());
            self.y -= leading;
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
                self.paragraph(&line.replace("**", ""), 10., INK);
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
        let severity = row["severity"].as_str().unwrap_or("Unrated").to_uppercase();
        self.paragraph(&format!("FINDING {n:03}    /    {severity}"), 9., TEAL);
        self.y -= 4.;
        let markdown = render::markdown(row)?;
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
