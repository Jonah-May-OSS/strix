use super::*;
use time::macros::datetime;
const NOW: OffsetDateTime = datetime!(2026-10-04 16:00 UTC);

fn picker(n: usize) -> Picker {
    Picker::new(Input {
        runs_dir: "strix_runs".into(),
        runs: (0..n)
            .map(|i| Row {
                run_name: format!("run_{i:02}"),
                title: if i == 2 {
                    "Inventory".into()
                } else {
                    String::new()
                },
                status: match i {
                    1 => "interrupted",
                    3 => "failed",
                    _ => "completed",
                }
                .into(),
                target: if i == 2 {
                    "https://café.invalid"
                } else {
                    "example.invalid"
                }
                .into(),
                started_at: "2026-10-04T15:48:00Z".into(),
                findings: i as u64,
                resumable: i != 3,
            })
            .collect(),
    })
}
fn key(p: &mut Picker, code: KeyCode) -> Action {
    p.key(KeyEvent::new(code, KeyModifiers::NONE), 12)
}
fn type_text(p: &mut Picker, s: &str) {
    for c in s.chars() {
        key(p, KeyCode::Char(c));
    }
}

#[test]
fn time_buckets_and_local_calendar() {
    for (stamp, want) in [
        ("2026-10-04T15:59:55Z", "just now"),
        ("2026-10-04T15:48:00", "12 min ago"),
        ("2026-10-04T12:59:00+00:00", "3 h ago"),
        ("2026-10-02T16:00:00Z", "2 d ago"),
        ("not a date", "not a date"),
        ("", "unknown"),
    ] {
        assert_eq!(relative(stamp, NOW), want)
    }
    assert!(relative("2026-01-02T10:00:00Z", NOW).starts_with("Jan "));
    assert!(relative("2025-01-02T10:00:00Z", NOW).ends_with("2025"));
}
#[test]
fn filter_fields_and_return_original_position() {
    for (term, index) in [
        ("RUN_02", 2),
        ("café", 2),
        ("INTERRUPTED", 1),
        (" inventory ", 2),
    ] {
        let mut p = picker(4);
        type_text(&mut p, term);
        assert_eq!(p.matches, [index]);
        assert_eq!(key(&mut p, KeyCode::Enter), Action::Select(index));
    }
}
#[test]
fn metadata_and_highlight() {
    let mut p = picker(4);
    let lines = p.lines(120, 30, NOW);
    assert!(lines[3].starts_with(" ❯ "));
    let text = lines.join("\n");
    for value in [
        "Resume a run",
        "4 runs in ./strix_runs",
        "12 min ago",
        "https://café.invalid",
        "Inventory",
        "interrupted",
        "failed · no state",
        "run_00",
        "run_01",
        "run_02",
        "run_03",
    ] {
        assert!(text.contains(value), "{value}: {text}")
    }
    key(&mut p, KeyCode::Down);
    assert_eq!(key(&mut p, KeyCode::Enter), Action::Select(1));
}
#[test]
fn search_edit_clear_cancel_and_no_match() {
    let mut p = picker(4);
    type_text(&mut p, "zzz");
    assert!(p
        .lines(110, 30, NOW)
        .join("\n")
        .contains("no runs match 'zzz'"));
    assert_eq!(key(&mut p, KeyCode::Enter), Action::Continue);
    assert_eq!(key(&mut p, KeyCode::Esc), Action::Continue);
    assert!(p.query.is_empty());
    type_text(&mut p, "é");
    assert!(p.lines(110, 30, NOW)[0].contains("search: é"));
    key(&mut p, KeyCode::Backspace);
    assert_eq!(p.matches.len(), 4);
    assert_eq!(key(&mut p, KeyCode::Esc), Action::Cancel);
    assert_eq!(
        p.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL), 12),
        Action::Cancel
    );
}
#[test]
fn unavailable_and_empty_never_select() {
    let mut p = picker(4);
    key(&mut p, KeyCode::End);
    assert_eq!(key(&mut p, KeyCode::Enter), Action::Continue);
    assert!(p
        .lines(110, 30, NOW)
        .join("\n")
        .contains("no saved agent state"));
    assert_eq!(key(&mut picker(0), KeyCode::Enter), Action::Continue);
}
#[test]
fn clamp_page_and_scroll() {
    let mut p = picker(40);
    key(&mut p, KeyCode::Up);
    assert_eq!(p.cursor, 0);
    assert_eq!(
        p.lines(110, 60, NOW)
            .iter()
            .filter(|s| s.contains("run_"))
            .count(),
        8
    );
    let first = p.lines(110, 12, NOW).join("\n");
    assert!(
        first.contains("run_00") && first.contains("more below") && !first.contains("more above")
    );
    key(&mut p, KeyCode::PageDown);
    assert_eq!(p.cursor, 4);
    key(&mut p, KeyCode::PageUp);
    assert_eq!(p.cursor, 0);
    key(&mut p, KeyCode::End);
    key(&mut p, KeyCode::Down);
    assert_eq!(p.cursor, 39);
    let last = p.lines(110, 12, NOW).join("\n");
    assert!(
        last.contains("run_39")
            && last.contains("more above")
            && !last.contains("more below")
            && !last.contains("run_00")
    );
    key(&mut p, KeyCode::Home);
    assert_eq!(p.cursor, 0);
}
#[test]
fn narrow_terminal_and_untrusted_text() {
    let mut p = picker(4);
    p.data.runs[0].title = "雪雪雪雪雪雪雪雪\x1b\n".into();
    for width in [1, 2, 3, 48, 110, 200] {
        for line in p.lines(width, 30, NOW) {
            assert!(line.width() < width && !line.chars().any(char::is_control))
        }
    }
}
#[test]
#[cfg(unix)]
fn redraw_and_interrupt_restore_cursor() {
    for draws in 0..=2 {
        let mut bytes = vec![];
        {
            let mut screen = Screen {
                out: &mut bytes,
                drawn: 0,
            };
            execute!(screen.out, Hide).unwrap();
            for _ in 0..draws {
                screen.draw(&picker(4).lines(110, 30, NOW)).unwrap()
            }
        }
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.starts_with("\x1b[?25l") && s.ends_with("\x1b[?25h"));
        if draws > 0 {
            assert!(s.contains("\x1b[J") && s.contains("run_01"))
        }
    }
}
#[test]
#[ignore = "local performance measurement"]
fn benchmark_filter_redraw() {
    let mut p = picker(10000);
    for (i, row) in p.data.runs.iter_mut().enumerate() {
        row.run_name = format!("run-{i:05}");
        row.status = "completed".into();
        row.target = "example.invalid".into();
        row.resumable = true;
        row.findings = 1;
        row.title = "Inventory".into();
        row.started_at = "2026-10-04T16:00:00Z".into();
    }
    let mut p = Picker::new(p.data);
    let mut samples = vec![];
    for n in 0..12 {
        let start = std::time::Instant::now();
        for code in [KeyCode::Char('e'), KeyCode::Backspace] {
            key(&mut p, code);
            std::hint::black_box(p.lines(110, 30, NOW));
        }
        if n >= 2 {
            samples.push(start.elapsed())
        }
    }
    samples.sort();
    eprintln!("median {:?}", (samples[4] + samples[5]) / 2);
}
