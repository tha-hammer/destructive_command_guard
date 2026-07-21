//! Characterization tests for the Redis CLI argument grammar.

#[cfg(test)]
mod tests {
    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> (Vec<String>, Vec<String>, bool) {
        let args = args(values);
        let (code_values, file_values, reads_stdin_as_code) =
            crate::evaluator::characterize_redis_cli_args(&args);
        (
            code_values.into_iter().map(str::to_owned).collect(),
            file_values.into_iter().map(str::to_owned).collect(),
            reads_stdin_as_code,
        )
    }

    #[test]
    fn repl_pipe_and_data_stdin_modes_match_the_existing_grammar() {
        assert_eq!(analyze(&[]), (vec![], vec![], true));
        assert_eq!(analyze(&["--pipe"]), (vec![], vec![], true));
        assert_eq!(
            analyze(&["-x", "SET", "note"]),
            (vec!["SET".to_owned()], vec![], false)
        );
        assert_eq!(
            analyze(&["-X", "script", "EVAL", "script", "0"]),
            (
                vec!["EVAL".to_owned(), "script".to_owned(), "0".to_owned()],
                vec![],
                true,
            )
        );
        assert_eq!(analyze(&["--askpass"]), (vec![], vec![], true));
        assert_eq!(
            analyze(&["--askpass", "GET", "key"]),
            (vec!["GET".to_owned()], vec![], false)
        );
    }

    #[test]
    fn direct_commands_and_script_sources_match_the_existing_grammar() {
        assert_eq!(
            analyze(&["GET", "key"]),
            (vec!["GET".to_owned()], vec![], false)
        );
        assert_eq!(
            analyze(&["EVAL", "return redis.call('FLUSHALL')", "0"]),
            (
                vec![
                    "EVAL".to_owned(),
                    "return redis.call('FLUSHALL')".to_owned(),
                ],
                vec![],
                false,
            )
        );
        assert_eq!(
            analyze(&["FUNCTION", "LOAD", "redis.register_function('f', f)"]),
            (
                vec![
                    "FUNCTION".to_owned(),
                    "redis.register_function('f', f)".to_owned(),
                ],
                vec![],
                false,
            )
        );
        assert_eq!(
            analyze(&["--eval", "script.lua"]),
            (vec![], vec!["script.lua".to_owned()], false)
        );

        for stdin_path in ["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"] {
            assert_eq!(
                analyze(&["--eval", stdin_path]),
                (vec![], vec![stdin_path.to_owned()], true),
                "stdin alias {stdin_path}"
            );
        }
        assert_eq!(analyze(&["--eval"]), (vec![], vec![], true));
    }

    #[test]
    fn recognized_option_arities_match_the_existing_grammar() {
        for option in [
            "-h",
            "-p",
            "-t",
            "-s",
            "-a",
            "-u",
            "-r",
            "-i",
            "-n",
            "-d",
            "-D",
            "--user",
            "--pass",
            "--sni",
            "--cacert",
            "--cacertdir",
            "--cert",
            "--key",
            "--tls-ciphers",
            "--tls-ciphersuites",
            "--show-pushes",
            "--pipe-timeout",
            "--pattern",
            "--quoted-pattern",
            "--memkeys-samples",
            "--keystats-samples",
            "--cursor",
            "--top",
            "--count",
        ] {
            assert_eq!(
                analyze(&[option, "VALUE", "GET", "key"]),
                (vec!["GET".to_owned()], vec![], false),
                "value option {option}"
            );
            assert_eq!(
                analyze(&[option]),
                (vec![], vec![], true),
                "missing value for {option}"
            );
        }

        for option in [
            "-2",
            "-3",
            "-c",
            "-e",
            "-4",
            "-6",
            "--tls",
            "--insecure",
            "--raw",
            "--no-raw",
            "--quoted-input",
            "--csv",
            "--json",
            "--quoted-json",
            "--verbose",
            "--no-auth-warning",
        ] {
            assert_eq!(
                analyze(&[option, "GET", "key"]),
                (vec!["GET".to_owned()], vec![], false),
                "flag option {option}"
            );
        }

        for option in [
            "--lru-test",
            "--rdb",
            "--functions-rdb",
            "--intrinsic-latency",
        ] {
            assert_eq!(
                analyze(&[option, "VALUE"]),
                (vec![], vec![], false),
                "non-REPL value option {option}"
            );
            assert_eq!(
                analyze(&[option]),
                (vec![], vec![], true),
                "missing value for {option}"
            );
        }

        for option in [
            "--scan",
            "--bigkeys",
            "--memkeys",
            "--keystats",
            "--hotkeys",
            "--stat",
            "--latency",
            "--latency-history",
            "--latency-dist",
            "--replica",
            "--ldb",
            "--ldb-sync-mode",
            "--cluster",
        ] {
            assert_eq!(
                analyze(&[option]),
                (vec![], vec![], false),
                "non-REPL flag {option}"
            );
        }
    }

    #[test]
    fn terminators_exit_flags_and_unknown_options_match_the_existing_grammar() {
        assert_eq!(
            analyze(&["--", "FLUSHALL", "ignored"]),
            (vec!["FLUSHALL".to_owned()], vec![], false)
        );
        assert_eq!(
            analyze(&["-X", "script", "--", "EVAL", "script", "0"]),
            (
                vec!["EVAL".to_owned(), "script".to_owned(), "0".to_owned()],
                vec![],
                true,
            )
        );
        for exit_flag in ["--help", "--version"] {
            assert_eq!(
                analyze(&[exit_flag, "FLUSHALL"]),
                (vec![], vec![], false),
                "exit flag {exit_flag}"
            );
        }
        assert_eq!(
            analyze(&["--future-option", "operand", "FLUSHALL"]),
            (
                vec![
                    "--future-option".to_owned(),
                    "operand".to_owned(),
                    "FLUSHALL".to_owned(),
                ],
                vec![],
                true,
            )
        );
    }
}
