//! psql command-line argument and nested-include analysis.

use std::path::Path;

use super::{
    CommandFileOperand, DatabaseMetaDialect, NestedReference, NestedReferenceScan,
    NestedReferenceScanError, command_file_operand, database_backslash_meta_fragments,
    file_path_may_read_stdin,
};
use crate::packs::AnalyzeArgs;

#[derive(Debug, Default)]
pub(crate) struct PsqlCliAnalysis<'args> {
    pub(crate) code_values: Vec<&'args str>,
    pub(crate) file_values: Vec<&'args str>,
    pub(crate) reads_stdin_as_code: bool,
    pub(crate) has_unverified_file_source: bool,
    pub(crate) no_psqlrc: bool,
    pub(crate) skips_startup_files: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct PsqlCliAnalyzer;

impl AnalyzeArgs for PsqlCliAnalyzer {
    type Analysis<'args> = PsqlCliAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        const LONG_VALUE_OPTIONS: &[&str] = &[
            "command",
            "dbname",
            "file",
            "set",
            "variable",
            "log-file",
            "output",
            "field-separator",
            "pset",
            "record-separator",
            "table-attr",
            "host",
            "port",
            "username",
        ];
        const LONG_FLAG_OPTIONS: &[&str] = &[
            "no-psqlrc",
            "single-transaction",
            "echo-all",
            "echo-errors",
            "echo-queries",
            "echo-hidden",
            "no-readline",
            "quiet",
            "single-step",
            "single-line",
            "no-align",
            "csv",
            "html",
            "tuples-only",
            "expanded",
            "field-separator-zero",
            "record-separator-zero",
            "no-password",
            "password",
        ];
        const SHORT_VALUE_OPTIONS: &[char] = &[
            'c', 'd', 'f', 'v', 'L', 'o', 'F', 'P', 'R', 'T', 'h', 'p', 'U',
        ];
        const SHORT_FLAG_OPTIONS: &[char] = &[
            'X', '1', 'a', 'b', 'e', 'E', 'n', 'q', 's', 'S', 'A', 'H', 't', 'x', 'z', '0', 'w',
            'W',
        ];

        let mut analysis = PsqlCliAnalysis::default();
        let mut has_command = false;
        let mut has_file = false;
        let mut options_ended = false;
        let mut index = 0usize;
        while index < args.len() {
            let arg = &args[index];
            if !options_ended && arg == "--" {
                options_ended = true;
                index += 1;
                continue;
            }
            if options_ended || !arg.starts_with('-') || arg == "-" {
                index += 1;
                continue;
            }

            if matches!(
                arg.as_str(),
                "-V" | "--version" | "-?" | "--help" | "-l" | "--list"
            ) || arg.starts_with("--help=")
            {
                analysis.skips_startup_files = true;
                return analysis;
            }

            if let Some(long) = arg.strip_prefix("--") {
                let (name, attached) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                if LONG_VALUE_OPTIONS.contains(&name) {
                    let value = if let Some(value) = attached {
                        value
                    } else if let Some(value) = args.get(index + 1) {
                        index += 1;
                        value
                    } else {
                        analysis.reads_stdin_as_code = true;
                        return analysis;
                    };
                    match name {
                        "command" => {
                            has_command = true;
                            analysis.code_values.push(value);
                        }
                        "file" => {
                            has_file = true;
                            analysis.file_values.push(value);
                        }
                        _ => {}
                    }
                    index += 1;
                    continue;
                }
                if LONG_FLAG_OPTIONS.contains(&name) && attached.is_none() {
                    analysis.no_psqlrc |= name == "no-psqlrc";
                    index += 1;
                    continue;
                }
            } else if let Some(short) = arg.strip_prefix('-') {
                let mut chars = short.chars();
                let option = chars.next().unwrap_or_default();
                let attached = chars.as_str();
                if SHORT_VALUE_OPTIONS.contains(&option) {
                    let value = if attached.is_empty() {
                        if let Some(value) = args.get(index + 1) {
                            index += 1;
                            value.as_str()
                        } else {
                            analysis.reads_stdin_as_code = true;
                            return analysis;
                        }
                    } else {
                        attached.strip_prefix('=').unwrap_or(attached)
                    };
                    match option {
                        'c' => {
                            has_command = true;
                            analysis.code_values.push(value);
                        }
                        'f' => {
                            has_file = true;
                            analysis.file_values.push(value);
                        }
                        _ => {}
                    }
                    index += 1;
                    continue;
                }
                if short.chars().all(|flag| SHORT_FLAG_OPTIONS.contains(&flag)) {
                    analysis.no_psqlrc |= short.contains('X');
                    index += 1;
                    continue;
                }
            }

            // Unknown/future option arity is ambiguous. It might consume a token
            // that looks like -c/-f, so never infer that stdin is disabled.
            analysis.reads_stdin_as_code = true;
            analysis
                .code_values
                .extend(args[index..].iter().map(String::as_str));
            return analysis;
        }

        for &command in &analysis.code_values {
            for include in psql_code_file_references(command) {
                match include {
                    CommandFileOperand::Path(path) => analysis.file_values.push(path),
                    CommandFileOperand::Missing => analysis.has_unverified_file_source = true,
                }
            }
        }
        analysis.reads_stdin_as_code = (!has_command && !has_file)
            || analysis
                .file_values
                .iter()
                .any(|path| file_path_may_read_stdin(path));
        analysis
    }
}

fn psql_code_file_references(command: &str) -> Vec<CommandFileOperand<'_>> {
    command
        .lines()
        .filter_map(|line| {
            command_file_operand(line, &["\\i", "\\ir", "\\include", "\\include_relative"])
        })
        .collect()
}

pub(crate) fn scan_nested_references(payload: &str) -> NestedReferenceScan<'_> {
    let mut references = Vec::new();
    let mut changed_directory = false;
    for fragment in database_backslash_meta_fragments(payload, DatabaseMetaDialect::PostgreSql) {
        if command_file_operand(fragment, &["\\cd"]).is_some() {
            changed_directory = true;
            continue;
        }
        let candidates = [
            ("\\ir", true),
            ("\\include_relative", true),
            ("\\i", false),
            ("\\include", false),
        ];
        for (command, relative_to_parent) in candidates {
            let Some(operand) = command_file_operand(fragment, &[command]) else {
                continue;
            };
            let CommandFileOperand::Path(path) = operand else {
                return Err(NestedReferenceScanError::MissingOperand);
            };
            let path = path.trim().trim_matches(['\'', '"']);
            if path.is_empty() || path.contains(':') {
                return Err(NestedReferenceScanError::DynamicPostgresqlPath);
            }
            references.push(NestedReference {
                path,
                relative_to_parent,
                deferred_error: (changed_directory && Path::new(path).is_relative())
                    .then_some(NestedReferenceScanError::PsqlIncludeAfterChangedDirectory),
            });
            break;
        }
    }
    Ok(references)
}

#[cfg(test)]
mod tests {
    use super::{NestedReferenceScanError, PsqlCliAnalyzer, scan_nested_references};
    use crate::packs::AnalyzeArgs;

    type Analysis = (Vec<String>, Vec<String>, bool, bool, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let analysis = PsqlCliAnalyzer.analyze_args(&args);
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
            analysis.no_psqlrc,
            analysis.skips_startup_files,
        )
    }

    type Reference = (String, bool, Option<&'static str>);

    fn scan(payload: &str) -> Result<Vec<Reference>, String> {
        scan_nested_references(payload)
            .map(|references| {
                references
                    .into_iter()
                    .map(|reference| {
                        (
                            reference.path.to_owned(),
                            reference.relative_to_parent,
                            reference
                                .deferred_error
                                .as_ref()
                                .map(NestedReferenceScanError::stable_reason),
                        )
                    })
                    .collect()
            })
            .map_err(|error| error.stable_reason().to_owned())
    }

    #[test]
    fn psql_cli_analyzer_implements_the_shared_borrowing_port() {
        fn assert_analyze_args_impl<T: AnalyzeArgs>() {}

        assert_analyze_args_impl::<PsqlCliAnalyzer>();
        let args = args(&["-c", "SELECT 1"]);
        let analysis = PsqlCliAnalyzer.analyze_args(&args);
        assert_eq!(analysis.code_values[0], args[1]);
    }

    #[test]
    #[ignore = "release-mode diagnostic benchmark"]
    fn database_analyzer_latency_profile() {
        const RUNS: u128 = 250_000;
        let cases = [
            ("psql_inline", args(&["-X", "-c", "DROP TABLE users"])),
            ("psql_file", args(&["-X", "-f", "/tmp/danger.psql"])),
            ("psql_stdin", args(&["-X"])),
        ];

        for (case_id, args) in cases {
            let started = std::time::Instant::now();
            for _ in 0..RUNS {
                std::hint::black_box(PsqlCliAnalyzer.analyze_args(std::hint::black_box(&args)));
            }
            let elapsed = started.elapsed();
            eprintln!(
                "{case_id}: {} ns/iteration ({RUNS} iterations)",
                elapsed.as_nanos() / RUNS
            );
        }
    }

    #[test]
    fn command_forms_report_inline_code_and_include_operands() {
        assert_eq!(
            analyze(&["-c", "DROP TABLE users"]),
            (
                vec!["DROP TABLE users".to_owned()],
                vec![],
                false,
                false,
                false,
                false
            )
        );
        assert_eq!(
            analyze(&["--command=SELECT 1"]),
            (
                vec!["SELECT 1".to_owned()],
                vec![],
                false,
                false,
                false,
                false
            )
        );
        assert_eq!(
            analyze(&["--command", "\\i child.psql"]),
            (
                vec!["\\i child.psql".to_owned()],
                vec!["child.psql".to_owned()],
                false,
                false,
                false,
                false,
            )
        );
        assert_eq!(
            analyze(&["-c\\include_relative nested/child.psql"]),
            (
                vec!["\\include_relative nested/child.psql".to_owned()],
                vec!["nested/child.psql".to_owned()],
                false,
                false,
                false,
                false,
            )
        );
        assert_eq!(
            analyze(&["-c", "\\i :script"]),
            (
                vec!["\\i :script".to_owned()],
                vec![":script".to_owned()],
                false,
                false,
                false,
                false,
            )
        );
        assert_eq!(
            analyze(&["-c", "\\i"]),
            (vec!["\\i".to_owned()], vec![], false, true, false, false)
        );
    }

    #[test]
    fn nested_include_scanner_preserves_spellings_and_parent_relative_facts() {
        assert_eq!(
            scan(
                "\\i root.psql\n\\include common.psql\n\\ir child.psql\n\\include_relative nested.psql\n"
            ),
            Ok(vec![
                ("root.psql".to_owned(), false, None),
                ("common.psql".to_owned(), false, None),
                ("child.psql".to_owned(), true, None),
                ("nested.psql".to_owned(), true, None),
            ])
        );
        assert_eq!(
            scan("SELECT '\\i inert.psql';\n-- \\ir ignored.psql\n/* \\include hidden.psql */\n"),
            Ok(vec![])
        );
    }

    #[test]
    fn nested_include_scanner_preserves_fail_closed_reasons() {
        assert_eq!(
            scan("\\i\n"),
            Err("an executable database include has no file operand".to_owned())
        );
        assert_eq!(
            scan("\\include :script\n"),
            Err("an executable database.postgresql include uses a dynamic file path".to_owned())
        );
        assert_eq!(
            scan("\\cd migrations\n\\ir child.psql\n"),
            Ok(vec![(
                "child.psql".to_owned(),
                true,
                Some(
                    "a psql include follows \\cd, so its effective directory cannot be proven statically"
                ),
            )])
        );
        assert_eq!(
            scan("\\cd migrations\n\\i /absolute/child.psql\n"),
            Ok(vec![("/absolute/child.psql".to_owned(), false, None)])
        );
    }

    #[test]
    fn file_forms_and_stdin_aliases_match_existing_semantics() {
        assert_eq!(
            analyze(&["-f", "migration.psql"]),
            (
                vec![],
                vec!["migration.psql".to_owned()],
                false,
                false,
                false,
                false
            )
        );
        assert_eq!(
            analyze(&["--file=migration.psql"]),
            (
                vec![],
                vec!["migration.psql".to_owned()],
                false,
                false,
                false,
                false
            )
        );
        for stdin_path in ["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"] {
            assert_eq!(
                analyze(&["--file", stdin_path]),
                (
                    vec![],
                    vec![stdin_path.to_owned()],
                    true,
                    false,
                    false,
                    false
                ),
                "stdin alias {stdin_path}"
            );
        }
    }

    #[test]
    fn bare_unknown_missing_and_terminated_options_remain_conservative() {
        assert_eq!(analyze(&[]), (vec![], vec![], true, false, false, false));
        assert_eq!(
            analyze(&["--future", "operand", "-c", "DROP TABLE users"]),
            (
                vec![
                    "--future".to_owned(),
                    "operand".to_owned(),
                    "-c".to_owned(),
                    "DROP TABLE users".to_owned(),
                ],
                vec![],
                true,
                false,
                false,
                false,
            )
        );
        for option in ["-c", "--command", "-f", "--file", "-d", "--dbname"] {
            assert_eq!(
                analyze(&[option]),
                (vec![], vec![], true, false, false, false),
                "missing operand for {option}"
            );
        }
        assert_eq!(
            analyze(&["--", "-c", "ignored"]),
            (vec![], vec![], true, false, false, false)
        );
        assert_eq!(
            analyze(&["-d", "-c", "app"]),
            (vec![], vec![], true, false, false, false)
        );
    }

    #[test]
    fn startup_flags_and_non_executable_exit_forms_are_distinct() {
        for values in [&["-X"][..], &["-Xq"][..], &["--no-psqlrc"][..]] {
            assert_eq!(
                analyze(values),
                (vec![], vec![], true, false, true, false),
                "startup suppression {values:?}"
            );
        }
        assert_eq!(
            analyze(&["--", "-X"]),
            (vec![], vec![], true, false, false, false)
        );
        for values in [
            &["-V"][..],
            &["--version"][..],
            &["-?"][..],
            &["--help"][..],
            &["--help=commands"][..],
            &["-l"][..],
            &["--list"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec![], vec![], false, false, false, true),
                "non-executable exit form {values:?}"
            );
        }
    }
}
