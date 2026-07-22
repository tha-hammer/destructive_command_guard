//! Characterization tests for the MySQL/MariaDB argument and include grammar.

#[cfg(test)]
mod tests {
    type Analysis = (Vec<String>, Vec<String>, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let (code_values, file_values, reads_stdin, unverified) =
            crate::evaluator::characterize_mysql_cli_args(&args);
        (
            code_values.into_iter().map(str::to_owned).collect(),
            file_values.into_iter().map(str::to_owned).collect(),
            reads_stdin,
            unverified,
        )
    }

    fn scan(payload: &str) -> Result<Vec<(String, bool)>, String> {
        crate::evaluator::characterize_mysql_nested_references(payload)
    }

    #[test]
    fn execute_and_init_forms_preserve_code_and_stdin_facts() {
        for values in [
            &["-e", "DROP TABLE users"][..],
            &["-eDROP TABLE users"][..],
            &["--execute=DROP TABLE users"][..],
            &["--execute", "DROP TABLE users"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec!["DROP TABLE users".to_owned()], vec![], false, false,),
                "execute form {values:?}"
            );
        }

        for (values, expected) in [
            (
                &["--init-command=SET sql_safe_updates=1"][..],
                "SET sql_safe_updates=1",
            ),
            (
                &["--init-command-add", "SET names utf8mb4"][..],
                "SET names utf8mb4",
            ),
        ] {
            assert_eq!(
                analyze(values),
                (vec![expected.to_owned()], vec![], true, false),
                "init form {values:?}"
            );
        }
    }

    #[test]
    fn execute_sources_report_static_missing_and_stdin_inputs() {
        assert_eq!(
            analyze(&["-e", "source child.sql; \\. sibling.sql"]),
            (
                vec!["source child.sql; \\. sibling.sql".to_owned()],
                vec!["child.sql".to_owned(), "sibling.sql".to_owned()],
                false,
                false,
            )
        );
        assert_eq!(
            analyze(&["-e", "source"]),
            (vec!["source".to_owned()], vec![], false, true)
        );
        for stdin_path in ["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"] {
            let source = format!("source {stdin_path}");
            assert_eq!(
                analyze(&["--execute", &source]),
                (vec![source], vec![stdin_path.to_owned()], true, false,),
                "stdin source {stdin_path}"
            );
        }
    }

    #[test]
    fn defaults_and_credential_options_do_not_become_sql() {
        assert_eq!(
            analyze(&["--defaults-file=/tmp/client.cnf"]),
            (vec![], vec!["/tmp/client.cnf".to_owned()], true, false,)
        );
        assert_eq!(
            analyze(&["--defaults-extra-file", "/tmp/extra.cnf", "-e", "SELECT 1"]),
            (
                vec!["SELECT 1".to_owned()],
                vec!["/tmp/extra.cnf".to_owned()],
                false,
                false,
            )
        );
        for values in [
            &["-psecret", "-e", "SELECT 1"][..],
            &["--password=secret", "-e", "SELECT 1"][..],
            &["--password", "secret", "-e", "SELECT 1"][..],
            &["--user", "root", "-e", "SELECT 1"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec!["SELECT 1".to_owned()], vec![], false, false),
                "credential form {values:?}"
            );
        }
    }

    #[test]
    fn bare_unknown_missing_and_terminated_options_remain_conservative() {
        assert_eq!(analyze(&[]), (vec![], vec![], true, false));
        assert_eq!(
            analyze(&["--future", "operand", "-e", "DROP TABLE users"]),
            (
                vec![
                    "--future".to_owned(),
                    "operand".to_owned(),
                    "-e".to_owned(),
                    "DROP TABLE users".to_owned(),
                ],
                vec![],
                true,
                false,
            )
        );
        for values in [
            &["-e"][..],
            &["--execute"][..],
            &["-D"][..],
            &["--database"][..],
            &["-D", "-e", "app"][..],
            &["--", "-e", "ignored"][..],
        ] {
            assert!(
                analyze(values).2,
                "missing or terminated option remains stdin-capable: {values:?}"
            );
        }
    }

    #[test]
    fn help_and_version_forms_do_not_start_an_executable_session() {
        for values in [
            &["-?"][..],
            &["--help"][..],
            &["-V"][..],
            &["--version"][..],
            &["--print-defaults"][..],
            &["--otel-help"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec![], vec![], false, false),
                "non-executable form {values:?}"
            );
        }
    }

    #[test]
    fn nested_scanner_preserves_statement_and_backslash_include_semantics() {
        assert_eq!(
            scan("source child.sql; SELECT 1;\n\\. sibling.sql\n"),
            Ok(vec![
                ("child.sql".to_owned(), false),
                ("sibling.sql".to_owned(), false),
                ("sibling.sql".to_owned(), false),
            ])
        );
        assert_eq!(
            scan(
                "SELECT 'source quoted.sql';\n-- source commented.sql\n# \\. commented.sql\n/* source blocked.sql */\nSELECT '\\. quoted.sql';\n"
            ),
            Ok(vec![])
        );
    }

    #[test]
    fn nested_scanner_preserves_fail_closed_reasons() {
        assert_eq!(
            scan("source\n"),
            Err("an executable database include has no file operand".to_owned())
        );
        assert_eq!(
            scan("source $(printf child.sql)\n"),
            Err("an executable database.mysql include uses a dynamic file path".to_owned())
        );
    }
}
