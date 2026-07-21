//! Behavior 5 gate (Issue #2): `src/evaluator.rs` must not access `pattern.regex`
//! (`.find` / `.is_match`) directly — every live destructive-pattern scan now goes
//! through `Pack::check_with_allowlist`. The sole allowed exception is the dead
//! legacy trait-impl path (`LegacySafePattern` / `LegacyDestructivePattern`), whose
//! only caller is a `#[test]`.
//!
//! Multi-line matching is required: rustfmt splits `.regex` and `.find(` across
//! lines (the `.find(` token lands on the line *after* `.regex`), so a line-based
//! grep matches nothing and would false-green. `\s` in the pattern below spans
//! newlines. This gate was proven RED on the pre-migration tree (10 `.regex.`
//! find/is_match lines) — a gate that cannot fail is not a gate.
//!
//! Precision: the pattern targets exactly the `.regex.`-field-access forms, so it
//! does not flag the two unrelated regex-execution sites that must remain —
//! `pattern.is_match` in the dead `evaluate_command_with_legacy` path and
//! `FALLBACK_PATTERNS.is_match` (a `RegexSet`).

use regex::Regex;

const EVALUATOR: &str = include_str!("../src/evaluator.rs");

/// The `.regex.find(` / `.regex.is_match(` field-access forms, tolerant of the
/// rustfmt line split (via `\s*`, where `\s` also matches `\n`).
fn regex_field_access() -> Regex {
    Regex::new(r"\.regex\s*\.\s*(?:find|is_match)\s*\(").unwrap()
}

/// Inclusive 1-based line ranges of the top-level legacy trait-impl blocks, where
/// direct `self.regex` access is the documented exception. Detected at runtime so
/// the gate survives line-number drift.
fn allowed_legacy_ranges(src: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut ranges = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("impl LegacySafePattern for")
            || line.starts_with("impl LegacyDestructivePattern for")
        {
            // A top-level `impl` block closes with `}` at column 0.
            let start = i + 1; // 1-based
            let end = lines
                .iter()
                .enumerate()
                .skip(i + 1)
                .find(|(_, l)| **l == "}")
                .map_or(lines.len(), |(j, _)| j + 1);
            ranges.push((start, end));
        }
    }
    ranges
}

fn line_of_offset(src: &str, offset: usize) -> usize {
    src[..offset].bytes().filter(|&b| b == b'\n').count() + 1
}

#[test]
fn evaluator_has_no_direct_pattern_regex_access_outside_legacy_impls() {
    let re = regex_field_access();
    let allowed = allowed_legacy_ranges(EVALUATOR);
    assert!(
        !allowed.is_empty(),
        "could not locate the legacy trait-impl blocks — did they move or get renamed? \
         Update this gate."
    );

    let violations: Vec<usize> = re
        .find_iter(EVALUATOR)
        .map(|m| line_of_offset(EVALUATOR, m.start()))
        .filter(|line| !allowed.iter().any(|&(s, e)| *line >= s && *line <= e))
        .collect();

    assert!(
        violations.is_empty(),
        "src/evaluator.rs accesses pattern.regex.find/.is_match directly at line(s) \
         {violations:?}; route matching through Pack::check_with_allowlist instead"
    );
}

/// Guards the gate against becoming vacuously green: it must still detect the known
/// legacy `.regex.` sites (two `is_match` + one `find`). If a refactor hides them,
/// this fails loudly rather than letting the primary gate pass on nothing.
#[test]
fn gate_still_detects_the_legacy_regex_sites() {
    let count = regex_field_access().find_iter(EVALUATOR).count();
    assert!(
        count >= 3,
        "expected at least the 3 legacy .regex.(find|is_match) sites; found {count} — \
         the gate may be matching nothing"
    );
}
