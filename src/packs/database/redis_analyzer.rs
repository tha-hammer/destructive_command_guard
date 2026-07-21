//! Redis CLI argument analysis.

use super::file_path_may_read_stdin;
use crate::packs::AnalyzeArgs;

#[derive(Debug, Default)]
pub(crate) struct RedisCliAnalysis<'args> {
    pub(crate) code_values: Vec<&'args str>,
    pub(crate) file_values: Vec<&'args str>,
    pub(crate) reads_stdin_as_code: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RedisCliAnalyzer;

impl AnalyzeArgs for RedisCliAnalyzer {
    type Analysis<'args> = RedisCliAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        const VALUE_OPTIONS: &[&str] = &[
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
            "-X",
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
        ];
        const FLAG_OPTIONS: &[&str] = &[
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
        ];
        const NON_REPL_FLAGS: &[&str] = &[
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
        ];
        const NON_REPL_VALUE_OPTIONS: &[&str] = &[
            "--lru-test",
            "--rdb",
            "--functions-rdb",
            "--intrinsic-latency",
        ];

        let mut index = 0usize;
        let mut analysis = RedisCliAnalysis::default();
        let mut positional_is_command = true;
        let mut non_repl_mode = false;
        let mut stdin_argument_mode = false;
        while index < args.len() {
            let arg = &args[index];
            if arg == "--" {
                if positional_is_command {
                    if stdin_argument_mode {
                        analysis
                            .code_values
                            .extend(args[index + 1..].iter().map(String::as_str));
                    } else if let Some(command) = args.get(index + 1) {
                        analysis.code_values.push(command);
                    }
                }
                return analysis;
            }
            if matches!(arg.as_str(), "--help" | "--version") {
                return RedisCliAnalysis::default();
            }
            if arg == "--pipe" {
                analysis.reads_stdin_as_code = true;
                positional_is_command = false;
                index += 1;
                continue;
            }
            if arg == "-x" {
                // `-x` appends stdin as the final argument of an argv-supplied
                // command (for example, `SET key <value>`). The bytes are data,
                // not a second Redis command stream.
                index += 1;
                continue;
            }
            if arg == "-X" {
                analysis.reads_stdin_as_code = true;
                stdin_argument_mode = true;
                if args.get(index + 1).is_none() {
                    return analysis;
                }
                index += 2;
                continue;
            }
            if arg == "--askpass" {
                // Authentication consumes one password from stdin. If no argv
                // command follows, the normal end-of-parse REPL rule below still
                // protects the remaining stream; with a command, stdin is data.
                index += 1;
                continue;
            }
            if arg == "--eval" {
                // The script path can be /dev/stdin, a process substitution, or a
                // symlink to fd 0. A pipeline feeding --eval therefore cannot be
                // proven irrelevant from argv alone.
                non_repl_mode = true;
                positional_is_command = false;
                let Some(script) = args.get(index + 1) else {
                    analysis.reads_stdin_as_code = true;
                    return analysis;
                };
                analysis.file_values.push(script);
                analysis.reads_stdin_as_code |= file_path_may_read_stdin(script);
                index += 2;
                continue;
            }
            if arg == "--cluster" {
                non_repl_mode = true;
                positional_is_command = false;
                index += 1;
                continue;
            }
            if NON_REPL_VALUE_OPTIONS.contains(&arg.as_str()) {
                non_repl_mode = true;
                positional_is_command = false;
                if args.get(index + 1).is_none() {
                    analysis.reads_stdin_as_code = true;
                    return analysis;
                }
                index += 2;
                continue;
            }
            if NON_REPL_FLAGS.contains(&arg.as_str()) {
                non_repl_mode = true;
                positional_is_command = false;
                index += 1;
                continue;
            }
            if VALUE_OPTIONS.contains(&arg.as_str()) {
                if args.get(index + 1).is_none() {
                    analysis.reads_stdin_as_code = true;
                    return analysis;
                }
                index += 2;
                continue;
            }
            if FLAG_OPTIONS.contains(&arg.as_str()) {
                index += 1;
                continue;
            }
            if arg.starts_with('-') {
                // Unknown/future options may consume one or more operands. Treat
                // every remaining token as a potential code-bearing argument and
                // keep stdin protected instead of guessing an arity.
                analysis.reads_stdin_as_code = true;
                analysis
                    .code_values
                    .extend(args[index..].iter().map(String::as_str));
                return analysis;
            }
            if positional_is_command {
                if stdin_argument_mode {
                    analysis
                        .code_values
                        .extend(args[index..].iter().map(String::as_str));
                } else {
                    analysis.code_values.push(arg);
                    if arg.eq_ignore_ascii_case("EVAL") {
                        if let Some(script) = args.get(index + 1) {
                            analysis.code_values.push(script);
                        }
                    } else if arg.eq_ignore_ascii_case("FUNCTION")
                        && args
                            .get(index + 1)
                            .is_some_and(|subcommand| subcommand.eq_ignore_ascii_case("LOAD"))
                    {
                        if let Some(library) = args.get(index + 2) {
                            analysis.code_values.push(library);
                        }
                    }
                }
            }
            return analysis;
        }
        if !non_repl_mode && !stdin_argument_mode {
            analysis.reads_stdin_as_code = true;
        }
        analysis
    }
}

#[cfg(test)]
mod tests {
    use super::RedisCliAnalyzer;
    use crate::packs::AnalyzeArgs;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> (Vec<String>, Vec<String>, bool) {
        let args = args(values);
        let analysis = RedisCliAnalyzer.analyze_args(&args);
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
        )
    }

    #[test]
    fn redis_cli_analyzer_implements_the_shared_borrowing_port() {
        fn assert_analyze_args_impl<T: AnalyzeArgs>() {}

        assert_analyze_args_impl::<RedisCliAnalyzer>();
        let args = args(&["EVAL", "return redis.call('PING')", "0"]);
        let analysis = RedisCliAnalyzer.analyze_args(&args);
        assert_eq!(analysis.code_values[1], args[1]);
    }

    #[test]
    #[ignore = "release-mode diagnostic benchmark"]
    fn database_analyzer_latency_profile() {
        const RUNS: u128 = 250_000;
        let cases = [
            (
                "redis_inline",
                args(&["EVAL", "return redis.call('FLUSHALL')", "0"]),
            ),
            ("redis_file", args(&["--eval", "/tmp/danger.lua"])),
            ("redis_stdin", args(&[])),
        ];

        for (case_id, args) in cases {
            let started = std::time::Instant::now();
            for _ in 0..RUNS {
                std::hint::black_box(RedisCliAnalyzer.analyze_args(std::hint::black_box(&args)));
            }
            let elapsed = started.elapsed();
            eprintln!(
                "{case_id}: {} ns/iteration ({RUNS} iterations)",
                elapsed.as_nanos() / RUNS
            );
        }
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
