//! Shared by the standalone display worker and the terminal extension.

// Escape terminal controls, Unicode line separators, and explicit direction
// overrides. Ordinary RTL letters and emoji joiners remain readable.
const UNSAFE_RANGES: &[(u32, u32)] = &[
    (0, 31),
    (127, 159),
    (0x61c, 0x61c),
    (0x200e, 0x200f),
    (0x2028, 0x202e),
    (0x2066, 0x2069),
];

fn visible_escape(code: u32) -> String {
    if code <= 0xff {
        format!("\\x{code:02x}")
    } else {
        format!("\\u{code:04x}")
    }
}

pub(super) fn push_visible(out: &mut String, c: char) {
    let code = c as u32;
    if UNSAFE_RANGES
        .iter()
        .any(|&(lo, hi)| (lo..=hi).contains(&code))
    {
        out.push_str(&visible_escape(code));
    } else {
        out.push(c);
    }
}

pub(super) fn escape_pairs() -> impl Iterator<Item = (u32, String)> {
    UNSAFE_RANGES
        .iter()
        .flat_map(|&(lo, hi)| lo..=hi)
        .map(|code| (code, visible_escape(code)))
}
