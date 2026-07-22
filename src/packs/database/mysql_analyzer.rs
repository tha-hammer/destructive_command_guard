//! MySQL/MariaDB command-line argument and nested-include analysis.

use super::{
    CommandFileOperand, DatabaseMetaDialect, NestedReference, NestedReferenceScan,
    NestedReferenceScanError, command_file_operand, database_backslash_meta_fragments,
    file_path_may_read_stdin,
};
use crate::packs::AnalyzeArgs;

#[derive(Debug, Default)]
pub(crate) struct MysqlCliAnalysis<'args> {
    pub(crate) code_values: Vec<&'args str>,
    pub(crate) file_values: Vec<&'args str>,
    pub(crate) reads_stdin_as_code: bool,
    pub(crate) has_unverified_file_source: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct MysqlCliAnalyzer;

impl AnalyzeArgs for MysqlCliAnalyzer {
    type Analysis<'args> = MysqlCliAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        const LONG_VALUE_OPTIONS: &[&str] = &[
            "authentication-oci-client-config-profile",
            "bind-address",
            "character-sets-dir",
            "compression-algorithms",
            "connect-timeout",
            "database",
            "default-auth",
            "default-character-set",
            "defaults-extra-file",
            "defaults-file",
            "defaults-group-suffix",
            "delimiter",
            "dns-srv-name",
            "histignore",
            "host",
            "load-data-local-dir",
            "login-path",
            "max-allowed-packet",
            "max-join-size",
            "net-buffer-length",
            "network-namespace",
            "oci-config-file",
            "otel_bsp_max_export_batch_size",
            "otel_bsp_max_queue_size",
            "otel_bsp_schedule_delay",
            "otel_exporter_otlp_traces_certificates",
            "otel_exporter_otlp_traces_client_certificates",
            "otel_exporter_otlp_traces_client_key",
            "otel_exporter_otlp_traces_compression",
            "otel_exporter_otlp_traces_endpoint",
            "otel_exporter_otlp_traces_headers",
            "otel_exporter_otlp_traces_protocol",
            "otel_exporter_otlp_traces_timeout",
            "otel_log_level",
            "otel_resource_attributes",
            "plugin-authentication-kerberos-client-mode",
            "plugin-dir",
            "port",
            "prompt",
            "protocol",
            "register-factor",
            "select-limit",
            "server-public-key-path",
            "shared-memory-base-name",
            "socket",
            "ssl-ca",
            "ssl-capath",
            "ssl-cert",
            "ssl-cipher",
            "ssl-crl",
            "ssl-crlpath",
            "ssl-fips-mode",
            "ssl-key",
            "ssl-mode",
            "ssl-session-data",
            "tee",
            "tls-ciphersuites",
            "tls-sni-servername",
            "tls-version",
            "user",
            "zstd-compression-level",
        ];
        const LONG_FLAG_OPTIONS: &[&str] = &[
            "auto-rehash",
            "auto-vertical-output",
            "batch",
            "binary-as-hex",
            "binary-mode",
            "column-names",
            "column-type-info",
            "commands",
            "comments",
            "compress",
            "connect-expired-password",
            "debug",
            "debug-check",
            "debug-info",
            "disable-auto-rehash",
            "disable-named-commands",
            "enable-cleartext-plugin",
            "force",
            "get-server-public-key",
            "html",
            "i-am-a-dummy",
            "ignore-spaces",
            "line-numbers",
            "local-infile",
            "named-commands",
            "no-auto-rehash",
            "no-beep",
            "no-defaults",
            "no-login-paths",
            "one-database",
            "pager",
            "plugin-authentication-webauthn-client-preserve-privacy",
            "pipe",
            "quick",
            "raw",
            "reconnect",
            "safe-updates",
            "show-warnings",
            "sigint-ignore",
            "silent",
            "ssl",
            "ssl-session-data-continue-on-failed-reuse",
            "syslog",
            "system-command",
            "table",
            "telemetry_client",
            "unbuffered",
            "verbose",
            "vertical",
            "wait",
            "xml",
        ];
        const SHORT_VALUE_OPTIONS: &[char] = &['D', 'h', 'P', 'S', 'u'];
        const SHORT_FLAG_OPTIONS: &[char] = &[
            'A', 'B', 'C', 'E', 'f', 'G', 'H', 'i', 'n', 'N', 'q', 'r', 's', 't', 'U', 'v', 'w',
            'X',
        ];

        let mut analysis = MysqlCliAnalysis::default();
        let mut has_execute = false;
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
            if matches!(arg.as_str(), "-?" | "--help" | "-V" | "--version")
                || matches!(arg.as_str(), "--print-defaults" | "--otel-help")
            {
                return MysqlCliAnalysis::default();
            }

            if let Some(long) = arg.strip_prefix("--") {
                let (name, attached) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                if matches!(name, "execute" | "init-command" | "init-command-add") {
                    let value = if let Some(value) = attached {
                        value
                    } else if let Some(value) = args.get(index + 1) {
                        index += 1;
                        value
                    } else {
                        analysis.reads_stdin_as_code = true;
                        return analysis;
                    };
                    analysis.code_values.push(value);
                    has_execute |= name == "execute";
                    index += 1;
                    continue;
                }
                if LONG_VALUE_OPTIONS.contains(&name) {
                    let value = attached.or_else(|| args.get(index + 1).map(String::as_str));
                    if attached.is_none() {
                        if args.get(index + 1).is_none() {
                            analysis.reads_stdin_as_code = true;
                            return analysis;
                        }
                        index += 1;
                    }
                    if matches!(name, "defaults-file" | "defaults-extra-file") {
                        analysis
                            .file_values
                            .push(value.expect("required option value was checked"));
                    }
                    index += 1;
                    continue;
                }
                if matches!(name, "password" | "password1" | "password2" | "password3")
                    || LONG_FLAG_OPTIONS.contains(&name)
                    || (name.starts_with("skip-") && attached.is_none())
                {
                    index += 1;
                    continue;
                }
            } else if let Some(short) = arg.strip_prefix('-') {
                let mut chars = short.chars();
                let option = chars.next().unwrap_or_default();
                let attached = chars.as_str();
                if option == 'e' {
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
                    analysis.code_values.push(value);
                    has_execute = true;
                    index += 1;
                    continue;
                }
                if SHORT_VALUE_OPTIONS.contains(&option) {
                    if attached.is_empty() {
                        if args.get(index + 1).is_none() {
                            analysis.reads_stdin_as_code = true;
                            return analysis;
                        }
                        index += 1;
                    }
                    index += 1;
                    continue;
                }
                if option == 'p' || (SHORT_FLAG_OPTIONS.contains(&option) && attached.is_empty()) {
                    index += 1;
                    continue;
                }
            }

            analysis.reads_stdin_as_code = true;
            analysis
                .code_values
                .extend(args[index..].iter().map(String::as_str));
            return analysis;
        }

        for &code in &analysis.code_values {
            for include in mysql_code_file_references(code) {
                match include {
                    CommandFileOperand::Path(path) => analysis.file_values.push(path),
                    CommandFileOperand::Missing => analysis.has_unverified_file_source = true,
                }
            }
        }
        analysis.reads_stdin_as_code = !has_execute
            || analysis
                .file_values
                .iter()
                .any(|path| file_path_may_read_stdin(path));
        analysis
    }
}

fn mysql_code_file_references(code: &str) -> Vec<CommandFileOperand<'_>> {
    code.lines()
        .flat_map(|line| line.split(';'))
        .filter_map(|statement| command_file_operand(statement, &["source", "\\."]))
        .collect()
}

pub(crate) fn scan_nested_references(payload: &str) -> NestedReferenceScan<'_> {
    let mut references = Vec::new();
    let statements =
        payload
            .lines()
            .flat_map(|line| line.split(';'))
            .chain(database_backslash_meta_fragments(
                payload,
                DatabaseMetaDialect::MySql,
            ));
    for statement in statements {
        let Some(operand) = command_file_operand(statement, &["source", "\\."]) else {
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
    use super::{MysqlCliAnalyzer, NestedReferenceScanError, scan_nested_references};
    use crate::packs::AnalyzeArgs;

    type Analysis = (Vec<String>, Vec<String>, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let analysis = MysqlCliAnalyzer.analyze_args(&args);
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
    fn mysql_cli_analyzer_implements_the_shared_borrowing_port() {
        fn assert_analyze_args_impl<T: AnalyzeArgs>() {}

        assert_analyze_args_impl::<MysqlCliAnalyzer>();
        let args = args(&["-e", "SELECT 1"]);
        let analysis = MysqlCliAnalyzer.analyze_args(&args);
        assert_eq!(analysis.code_values[0], args[1]);
    }

    #[test]
    #[ignore = "release-mode diagnostic benchmark"]
    fn database_analyzer_latency_profile() {
        const RUNS: u128 = 250_000;
        let cases = [
            ("mysql_inline", args(&["-e", "DROP TABLE users"])),
            ("mysql_file", args(&["--defaults-file", "/tmp/client.cnf"])),
            ("mysql_stdin", args(&[])),
        ];

        for (case_id, args) in cases {
            let started = std::time::Instant::now();
            for _ in 0..RUNS {
                std::hint::black_box(MysqlCliAnalyzer.analyze_args(std::hint::black_box(&args)));
            }
            let elapsed = started.elapsed();
            eprintln!(
                "{case_id}: {} ns/iteration ({RUNS} iterations)",
                elapsed.as_nanos() / RUNS
            );
        }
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
            Ok(vec![("$(printf".to_owned(), false)])
        );
        assert_eq!(
            NestedReferenceScanError::DynamicMysqlPath.stable_reason(),
            "an executable database.mysql include uses a dynamic file path"
        );
    }
}
