//! Characterization tests for the psql argument and nested-include grammar.

#[cfg(test)]
mod tests {
    type Analysis = (Vec<String>, Vec<String>, bool, bool, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let (code_values, file_values, reads_stdin, unverified, no_psqlrc, skips_startup) =
            crate::evaluator::characterize_psql_cli_args(&args);
        (
            code_values.into_iter().map(str::to_owned).collect(),
            file_values.into_iter().map(str::to_owned).collect(),
            reads_stdin,
            unverified,
            no_psqlrc,
            skips_startup,
        )
    }

    fn scan(payload: &str) -> Result<Vec<(String, bool)>, String> {
        crate::evaluator::characterize_psql_nested_references(payload)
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
                ("root.psql".to_owned(), false),
                ("common.psql".to_owned(), false),
                ("child.psql".to_owned(), true),
                ("nested.psql".to_owned(), true),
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
            Err(
                "a psql include follows \\cd, so its effective directory cannot be proven statically"
                    .to_owned()
            )
        );
        assert_eq!(
            scan("\\cd migrations\n\\i /absolute/child.psql\n"),
            Ok(vec![("/absolute/child.psql".to_owned(), false)])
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
