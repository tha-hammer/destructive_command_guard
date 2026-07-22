//! Characterization tests for SQLite argument and `.read` grammar.

#[cfg(test)]
mod tests {
    type Analysis = (Vec<String>, Vec<String>, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let (code_values, file_values, reads_stdin, unverified) =
            crate::evaluator::characterize_sqlite_cli_args(&args);
        (
            code_values.into_iter().map(str::to_owned).collect(),
            file_values.into_iter().map(str::to_owned).collect(),
            reads_stdin,
            unverified,
        )
    }

    fn scan(payload: &str) -> Result<Vec<(String, bool)>, String> {
        crate::evaluator::characterize_sqlite_nested_references(payload)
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
        for payload in [".read $SQLITE_FILE", ".rea $(printf child.sqlite)"] {
            assert_eq!(
                scan(payload),
                Err("an executable database.sqlite include uses a dynamic file path".to_owned()),
                "dynamic payload {payload}"
            );
        }
    }
}
