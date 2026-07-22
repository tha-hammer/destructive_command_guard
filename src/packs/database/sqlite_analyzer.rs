//! SQLite command-line argument and nested `.read` analysis.

use super::{
    CommandFileOperand, NestedReference, NestedReferenceScan, NestedReferenceScanError,
    command_file_operand, file_path_may_read_stdin,
};
use crate::packs::AnalyzeArgs;

#[derive(Debug, Default)]
pub(crate) struct SqliteCliAnalysis<'args> {
    pub(crate) code_values: Vec<&'args str>,
    pub(crate) file_values: Vec<&'args str>,
    pub(crate) reads_stdin_as_code: bool,
    pub(crate) has_unverified_file_source: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SqliteCliAnalyzer;

impl AnalyzeArgs for SqliteCliAnalyzer {
    type Analysis<'args> = SqliteCliAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        const ONE_VALUE_OPTIONS: &[&str] = &[
            "cmd",
            "escape",
            "heap",
            "init",
            "maxsize",
            "mmap",
            "newline",
            "nonce",
            "nullvalue",
            "separator",
            "vfs",
        ];
        const TWO_VALUE_OPTIONS: &[&str] = &["lookaside", "pagecache"];
        const FLAG_OPTIONS: &[&str] = &[
            "append",
            "ascii",
            "bail",
            "batch",
            "box",
            "column",
            "csv",
            "deserialize",
            "echo",
            "header",
            "noheader",
            "html",
            "ifexists",
            "interactive",
            "json",
            "line",
            "list",
            "markdown",
            "memtrace",
            "nofollow",
            "no-rowid-in-view",
            "pcachetrace",
            "quote",
            "readonly",
            "safe",
            "stats",
            "table",
            "tabs",
            "unsafe-testing",
            "vfstrace",
            "zip",
            "no-utf8",
            "utf8",
        ];

        let mut analysis = SqliteCliAnalysis::default();
        let mut positionals = Vec::new();
        let mut options_ended = false;
        let mut index = 0usize;
        while index < args.len() {
            let arg = &args[index];
            if !options_ended && arg == "--" {
                options_ended = true;
                index += 1;
                continue;
            }
            if options_ended || !arg.starts_with('-') {
                positionals.push(arg.as_str());
                index += 1;
                continue;
            }

            if arg == "-A" || arg.starts_with("-A") || arg == "--A" {
                return SqliteCliAnalysis::default();
            }
            let option = arg
                .strip_prefix("--")
                .or_else(|| arg.strip_prefix('-'))
                .unwrap_or_default();
            if matches!(option, "help" | "version") {
                return SqliteCliAnalysis::default();
            }
            if ONE_VALUE_OPTIONS.contains(&option) {
                let Some(value) = args.get(index + 1) else {
                    analysis.reads_stdin_as_code = true;
                    return analysis;
                };
                match option {
                    "cmd" => analysis.code_values.push(value),
                    "init" => analysis.file_values.push(value),
                    _ => {}
                }
                index += 2;
                continue;
            }
            if TWO_VALUE_OPTIONS.contains(&option) {
                if args.get(index + 2).is_none() {
                    analysis.reads_stdin_as_code = true;
                    return analysis;
                }
                index += 3;
                continue;
            }
            if FLAG_OPTIONS.contains(&option) {
                index += 1;
                continue;
            }

            // Unknown/future option arity is ambiguous. Preserve every remaining
            // token as a possible code-bearing operand and fail closed for stdin.
            analysis.reads_stdin_as_code = true;
            analysis
                .code_values
                .extend(args[index..].iter().map(String::as_str));
            return analysis;
        }

        analysis
            .code_values
            .extend(positionals.iter().skip(1).copied());
        for &code in &analysis.code_values {
            for include in sqlite_code_file_references(code) {
                match include {
                    CommandFileOperand::Path(path) => analysis.file_values.push(path),
                    CommandFileOperand::Missing => analysis.has_unverified_file_source = true,
                }
            }
        }
        analysis.reads_stdin_as_code = positionals.len() <= 1
            || analysis
                .file_values
                .iter()
                .any(|path| file_path_may_read_stdin(path));
        analysis
    }
}

fn sqlite_code_file_references(code: &str) -> Vec<CommandFileOperand<'_>> {
    code.lines()
        .filter_map(|line| command_file_operand(line, &[".rea", ".read"]))
        .collect()
}

pub(crate) fn scan_nested_references(payload: &str) -> NestedReferenceScan<'_> {
    let mut references = Vec::new();
    for line in payload.lines() {
        let Some(operand) = command_file_operand(line, &[".rea", ".read"]) else {
            continue;
        };
        let CommandFileOperand::Path(path) = operand else {
            return Err(NestedReferenceScanError::MissingOperand);
        };
        references.push(NestedReference {
            path: path.trim().trim_matches(['\'', '"']),
            relative_to_parent: false,
            deferred_error: None,
        });
    }
    Ok(references)
}

#[cfg(test)]
mod tests {
    use super::{NestedReferenceScanError, SqliteCliAnalyzer, scan_nested_references};
    use crate::packs::AnalyzeArgs;

    type Analysis = (Vec<String>, Vec<String>, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let analysis = SqliteCliAnalyzer.analyze_args(&args);
        (
            analysis
                .code_values
                .into_iter()
                .map(str::to_owned)
                .collect(),
            analysis
                .file_values
                .into_iter()
                .map(str::to_owned)
                .collect(),
            analysis.reads_stdin_as_code,
            analysis.has_unverified_file_source,
        )
    }

    fn scan(payload: &str) -> Result<Vec<(String, bool)>, String> {
        scan_nested_references(payload)
            .map(|references| {
                references
                    .into_iter()
                    .map(|reference| (reference.path.to_owned(), reference.relative_to_parent))
                    .collect()
            })
            .map_err(|error| error.stable_reason().to_owned())
    }

    #[test]
    fn sqlite_cli_analyzer_implements_the_shared_borrowing_port() {
        fn assert_analyze_args_impl<T: AnalyzeArgs>() {}

        assert_analyze_args_impl::<SqliteCliAnalyzer>();
        let args = args(&["app.db", "SELECT 1"]);
        let analysis = SqliteCliAnalyzer.analyze_args(&args);
        assert_eq!(analysis.code_values[0], args[1]);
    }

    #[test]
    #[ignore = "release-mode diagnostic benchmark"]
    fn database_analyzer_latency_profile() {
        const RUNS: u128 = 250_000;
        let cases = [
            ("sqlite_inline", args(&["app.db", "DROP TABLE users"])),
            (
                "sqlite_file",
                args(&["-init", "/tmp/root.sqlite", "app.db", "SELECT 1"]),
            ),
            ("sqlite_stdin", args(&["app.db"])),
        ];

        for (case_id, args) in cases {
            let started = std::time::Instant::now();
            for _ in 0..RUNS {
                std::hint::black_box(SqliteCliAnalyzer.analyze_args(std::hint::black_box(&args)));
            }
            let elapsed = started.elapsed();
            eprintln!(
                "{case_id}: {} ns/iteration ({RUNS} iterations)",
                elapsed.as_nanos() / RUNS
            );
        }
    }

    #[test]
    fn database_inline_and_stdin_roles_are_preserved() {
        assert_eq!(analyze(&[]), (vec![], vec![], true, false));
        assert_eq!(
            analyze(&["app.db"]),
            (vec![], vec![], true, false),
            "a database-only invocation reads executable stdin"
        );
        assert_eq!(
            analyze(&["app.db", "DROP TABLE users;"]),
            (vec!["DROP TABLE users;".to_owned()], vec![], false, false,)
        );
        assert_eq!(
            analyze(&["--", "app.db", "SELECT 1;"]),
            (vec!["SELECT 1;".to_owned()], vec![], false, false)
        );
    }

    #[test]
    fn command_and_init_options_preserve_code_file_and_stdin_facts() {
        assert_eq!(
            analyze(&["-cmd", "PRAGMA foreign_keys=ON", "app.db"]),
            (
                vec!["PRAGMA foreign_keys=ON".to_owned()],
                vec![],
                true,
                false,
            ),
            "-cmd executes before entering the stdin-capable session"
        );
        assert_eq!(
            analyze(&["--init", "root.sqlite", "app.db", "SELECT 1;"]),
            (
                vec!["SELECT 1;".to_owned()],
                vec!["root.sqlite".to_owned()],
                false,
                false,
            )
        );
    }

    #[test]
    fn dot_read_sources_report_static_missing_and_stdin_inputs() {
        let code = ".read child.sqlite\n.rea \"sibling.sqlite\"";
        assert_eq!(
            analyze(&["app.db", code]),
            (
                vec![code.to_owned()],
                vec!["child.sqlite".to_owned(), "sibling.sqlite".to_owned()],
                false,
                false,
            )
        );
        assert_eq!(
            analyze(&["app.db", ".read"]),
            (vec![".read".to_owned()], vec![], false, true)
        );
        for stdin_path in ["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"] {
            let source = format!(".read {stdin_path}");
            assert_eq!(
                analyze(&["app.db", &source]),
                (vec![source], vec![stdin_path.to_owned()], true, false,),
                "stdin source {stdin_path}"
            );
        }
    }

    #[test]
    fn recognized_option_arities_do_not_become_sql() {
        for option in [
            "-cmd",
            "--escape",
            "-heap",
            "--init",
            "-maxsize",
            "--mmap",
            "-newline",
            "--nonce",
            "-nullvalue",
            "--separator",
            "-vfs",
        ] {
            let analysis = analyze(&[option, "VALUE", "app.db", "DROP TABLE users;"]);
            assert!(!analysis.2, "direct SQL suppresses stdin after {option}");
            assert!(
                analysis.0.contains(&"DROP TABLE users;".to_owned()),
                "direct SQL must remain a code slot after {option}"
            );
        }

        for option in ["-lookaside", "--pagecache"] {
            assert_eq!(
                analyze(&[option, "1024", "32", "app.db", "DROP TABLE users;"]),
                (vec!["DROP TABLE users;".to_owned()], vec![], false, false,)
            );
        }
    }

    #[test]
    fn unknown_missing_and_terminated_options_remain_conservative() {
        assert_eq!(
            analyze(&["--future-option", "VALUE", "app.db", "DROP TABLE users;"]),
            (
                vec![
                    "--future-option".to_owned(),
                    "VALUE".to_owned(),
                    "app.db".to_owned(),
                    "DROP TABLE users;".to_owned(),
                ],
                vec![],
                true,
                false,
            )
        );
        for values in [
            &["-cmd"][..],
            &["--init"][..],
            &["-lookaside", "1024"][..],
            &["--pagecache"][..],
        ] {
            assert!(
                analyze(values).2,
                "missing option value stays stdin-capable: {values:?}"
            );
        }
        assert_eq!(
            analyze(&["--", "-cmd", "ignored"]),
            (vec!["ignored".to_owned()], vec![], false, false),
            "after --, option-looking values are positional"
        );
    }

    #[test]
    fn archive_help_and_version_forms_do_not_start_an_executable_session() {
        for values in [
            &["-A", "archive.db"][..],
            &["-Aarchive.db"][..],
            &["--A", "archive.db"][..],
            &["--help"][..],
            &["--version"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec![], vec![], false, false),
                "non-executable form {values:?}"
            );
        }
    }

    #[test]
    fn nested_scanner_preserves_static_missing_and_dynamic_read_semantics() {
        assert_eq!(
            scan(".read child.sqlite\n  .rea 'sibling.sqlite'\n.read \"third.sqlite\""),
            Ok(vec![
                ("child.sqlite".to_owned(), false),
                ("sibling.sqlite".to_owned(), false),
                ("third.sqlite".to_owned(), false),
            ])
        );
        assert_eq!(scan(".reading inert.sqlite\nSELECT 1;"), Ok(vec![]));
        assert_eq!(
            scan(".read"),
            Err("an executable database include has no file operand".to_owned())
        );
        assert_eq!(
            scan(".read $SQLITE_FILE"),
            Ok(vec![("$SQLITE_FILE".to_owned(), false)])
        );
        assert_eq!(
            scan(".rea $(printf child.sqlite)"),
            Ok(vec![("$(printf".to_owned(), false)])
        );
        assert_eq!(
            NestedReferenceScanError::DynamicSqlitePath.stable_reason(),
            "an executable database.sqlite include uses a dynamic file path"
        );
    }
}
