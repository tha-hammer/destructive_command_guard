//! Pack-owned analysis for Snowflake CLI arguments and resolved SQL payloads.

use super::snowflake::{SnowflakeTemplating, UNEXPECTED_POSITIONAL_REASON};
use crate::packs::AnalyzeArgs;

/// Pack-owned Snowflake CLI analyzer.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SnowflakeAnalyzer;

/// Parsed code-bearing surfaces of one `snow sql` argv vector.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SnowSqlCliAnalysis<'args> {
    /// SQL values supplied by `-q` / `--query`.
    pub(crate) query_values: Vec<&'args str>,
    /// Files supplied by repeatable `-f` / `--filename`.
    pub(crate) file_values: Vec<&'args str>,
    /// Whether stdin is executable SQL (`-i`, a stdin pseudo-file, or REPL).
    pub(crate) reads_stdin_as_code: bool,
    /// Whether nested remote sources are rejected by the CLI.
    pub(crate) local_only: bool,
    /// Effective client-side templating behavior.
    pub(crate) templating: SnowflakeTemplating,
    /// Whether SQL comments survive client-side templating.
    pub(crate) retain_comments: bool,
    /// Why argv analysis must fail closed, if option arity was ambiguous.
    pub(crate) unverified_reason: Option<&'static str>,
}

impl SnowSqlCliAnalysis<'_> {
    /// True when the argv vector is a modern `snow sql` invocation.
    #[must_use]
    pub(crate) fn is_sql_command(&self) -> bool {
        !self.query_values.is_empty()
            || !self.file_values.is_empty()
            || self.reads_stdin_as_code
            || self.local_only
            || self.unverified_reason.is_some()
    }
}

impl AnalyzeArgs for SnowflakeAnalyzer {
    type Analysis<'args> = SnowSqlCliAnalysis<'args>;

    /// Parse arguments after the `snow` executable and identify executable SQL.
    ///
    /// Unknown/future options are fail-closed because their arity can hide a later
    /// `-q` or `-f` operand. `snow sql` without an explicit source enters the REPL,
    /// so stdin remains code-bearing when the shell supplies a pipe or redirect.
    fn analyze_args<'args>(&self, args: &'args [String]) -> SnowSqlCliAnalysis<'args> {
        const VALUE_OPTIONS: &[&str] = &[
            "variable",
            "enable-templating",
            "project",
            "env",
            "connection",
            "environment",
            "host",
            "port",
            "account",
            "accountname",
            "user",
            "username",
            "password",
            "authenticator",
            "workload-identity-provider",
            "private-key-file",
            "private-key-path",
            "token",
            "token-file-path",
            "database",
            "dbname",
            "schema",
            "schemaname",
            "role",
            "rolename",
            "warehouse",
            "mfa-passcode",
            "diag-log-path",
            "diag-allowlist-path",
            "oauth-client-id",
            "oauth-client-secret",
            "oauth-authorization-url",
            "oauth-token-request-url",
            "oauth-redirect-uri",
            "oauth-scope",
            "format",
            "decimal-precision",
        ];
        const FLAG_OPTIONS: &[&str] = &[
            "retain-comments",
            "single-transaction",
            "no-single-transaction",
            "local-only",
            "no-prompt-exit-repl",
            "temporary-connection",
            "enable-diag",
            "oauth-disable-pkce",
            "oauth-enable-refresh-tokens",
            "oauth-enable-single-use-refresh-tokens",
            "client-store-temporary-credential",
            "verbose",
            "debug",
            "silent",
            "enhanced-exit-codes",
        ];

        let mut pre_index = 0usize;
        let sql_index = loop {
            let Some(arg) = args.get(pre_index) else {
                return SnowSqlCliAnalysis::default();
            };
            if matches!(arg.as_str(), "--help" | "-h" | "--version" | "-V") {
                return SnowSqlCliAnalysis::default();
            }
            if arg == "sql" {
                break pre_index;
            }
            if let Some(long) = arg.strip_prefix("--") {
                let (name, attached) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                if VALUE_OPTIONS.contains(&name) {
                    if attached.is_none() {
                        if args.get(pre_index + 1).is_none() {
                            return SnowSqlCliAnalysis::default();
                        }
                        pre_index += 2;
                    } else {
                        pre_index += 1;
                    }
                    continue;
                }
                if FLAG_OPTIONS.contains(&name) && attached.is_none() {
                    pre_index += 1;
                    continue;
                }
                return ambiguous_pre_sql_option(args, pre_index);
            }
            if matches!(arg.as_str(), "-D" | "-p" | "-c") {
                if args.get(pre_index + 1).is_none() {
                    return SnowSqlCliAnalysis::default();
                }
                pre_index += 2;
                continue;
            }
            if arg.starts_with("-D") || arg.starts_with("-p") || arg.starts_with("-c") {
                pre_index += 1;
                continue;
            }
            if matches!(arg.as_str(), "-x" | "-v") {
                pre_index += 1;
                continue;
            }
            if arg.starts_with('-') {
                return ambiguous_pre_sql_option(args, pre_index);
            }
            // The first positional token is the command group. A connection or
            // option value named `sql` must not be mistaken for that group.
            return SnowSqlCliAnalysis::default();
        };

        let mut analysis = SnowSqlCliAnalysis::default();
        let mut explicit_source = false;
        let mut index = sql_index + 1;
        while index < args.len() {
            let arg = &args[index];
            if matches!(arg.as_str(), "--help" | "-h") {
                return SnowSqlCliAnalysis::default();
            }
            if arg == "--" {
                analysis.unverified_reason = Some(
                    "snow sql accepts no positional SQL operands, but argv contains an option terminator",
                );
                break;
            }
            if matches!(arg.as_str(), "-q" | "--query") {
                let Some(value) = args.get(index + 1) else {
                    analysis.unverified_reason =
                        Some("snow sql query option is missing its SQL operand");
                    break;
                };
                analysis.query_values.push(value);
                explicit_source = true;
                index += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--query=") {
                if value.is_empty() {
                    analysis.unverified_reason =
                        Some("snow sql query option has an empty attached operand");
                    break;
                }
                analysis.query_values.push(value);
                explicit_source = true;
                index += 1;
                continue;
            }
            if let Some(value) = arg
                .strip_prefix("-q")
                .and_then(|value| (!value.is_empty()).then_some(value.trim_start_matches('=')))
            {
                if value.is_empty() {
                    analysis.unverified_reason =
                        Some("snow sql query option has an empty attached operand");
                    break;
                }
                analysis.query_values.push(value);
                explicit_source = true;
                index += 1;
                continue;
            }
            if matches!(arg.as_str(), "-f" | "--filename") {
                let Some(value) = args.get(index + 1) else {
                    analysis.unverified_reason =
                        Some("snow sql filename option is missing its path operand");
                    break;
                };
                if path_reads_stdin(value) {
                    analysis.reads_stdin_as_code = true;
                } else {
                    analysis.file_values.push(value);
                }
                explicit_source = true;
                index += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--filename=") {
                if value.is_empty() {
                    analysis.unverified_reason =
                        Some("snow sql filename option has an empty attached operand");
                    break;
                }
                if path_reads_stdin(value) {
                    analysis.reads_stdin_as_code = true;
                } else {
                    analysis.file_values.push(value);
                }
                explicit_source = true;
                index += 1;
                continue;
            }
            if let Some(value) = arg
                .strip_prefix("-f")
                .and_then(|value| (!value.is_empty()).then_some(value.trim_start_matches('=')))
            {
                if value.is_empty() {
                    analysis.unverified_reason =
                        Some("snow sql filename option has an empty attached operand");
                    break;
                }
                if path_reads_stdin(value) {
                    analysis.reads_stdin_as_code = true;
                } else {
                    analysis.file_values.push(value);
                }
                explicit_source = true;
                index += 1;
                continue;
            }
            if matches!(arg.as_str(), "-i" | "--stdin") {
                analysis.reads_stdin_as_code = true;
                explicit_source = true;
                index += 1;
                continue;
            }

            if let Some(long) = arg.strip_prefix("--") {
                let (name, attached) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                if name == "local-only" && attached.is_none() {
                    analysis.local_only = true;
                    index += 1;
                    continue;
                }
                if name == "retain-comments" && attached.is_none() {
                    analysis.retain_comments = true;
                    index += 1;
                    continue;
                }
                if VALUE_OPTIONS.contains(&name) {
                    let value = if let Some(value) = attached {
                        value
                    } else if let Some(value) = args.get(index + 1) {
                        index += 1;
                        value
                    } else {
                        analysis.unverified_reason =
                            Some("snow sql option is missing its required value");
                        break;
                    };
                    if name == "enable-templating" {
                        analysis.templating = if value.eq_ignore_ascii_case("none") {
                            SnowflakeTemplating::Disabled
                        } else {
                            SnowflakeTemplating::Enabled
                        };
                    }
                    index += 1;
                    continue;
                }
                if FLAG_OPTIONS.contains(&name) && attached.is_none() {
                    index += 1;
                    continue;
                }
                analysis.unverified_reason = Some(
                    "snow sql contains an unknown option whose operand arity cannot be proven",
                );
                break;
            }

            if matches!(arg.as_str(), "-D" | "-p" | "-c") {
                if args.get(index + 1).is_none() {
                    analysis.unverified_reason =
                        Some("snow sql short option is missing its required value");
                    break;
                }
                index += 2;
                continue;
            }
            if arg.starts_with("-D") || arg.starts_with("-p") || arg.starts_with("-c") {
                if arg.len() == 2 {
                    analysis.unverified_reason =
                        Some("snow sql short option is missing its required value");
                    break;
                }
                index += 1;
                continue;
            }
            if matches!(arg.as_str(), "-x" | "-v") {
                index += 1;
                continue;
            }
            if arg.starts_with('-') {
                analysis.unverified_reason = Some(
                    "snow sql contains an unknown short option whose operand arity cannot be proven",
                );
                break;
            }

            analysis.unverified_reason = Some(UNEXPECTED_POSITIONAL_REASON);
            break;
        }

        if !explicit_source && analysis.unverified_reason.is_none() {
            analysis.reads_stdin_as_code = true;
        }
        analysis
    }
}

fn path_reads_stdin(path: &str) -> bool {
    let normalized = path.trim().trim_matches(['\'', '"']);
    matches!(
        normalized,
        "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0"
    ) || normalized.starts_with("/dev/fd/0/")
        || normalized.starts_with("/proc/self/fd/0/")
}

fn ambiguous_pre_sql_option(args: &[String], option_index: usize) -> SnowSqlCliAnalysis<'_> {
    let mut analysis = SnowSqlCliAnalysis::default();
    if args[option_index + 1..].iter().any(|arg| arg == "sql") {
        analysis.unverified_reason = Some(
            "snow contains an unknown global option whose operand arity obscures a later sql command",
        );
    }
    analysis
}

#[cfg(test)]
mod tests {
    use super::{SnowSqlCliAnalysis, SnowflakeAnalyzer, SnowflakeTemplating};
    use crate::packs::AnalyzeArgs;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    fn analyze(args: &[String]) -> SnowSqlCliAnalysis<'_> {
        SnowflakeAnalyzer.analyze_args(args)
    }

    fn assert_analyze_args_impl<T: AnalyzeArgs>() {}

    #[test]
    fn implements_the_shared_analyze_args_port_with_argv_borrowing() {
        assert_analyze_args_impl::<SnowflakeAnalyzer>();

        let args = strings(&["sql", "-q", "SELECT 1"]);
        let analysis = analyze(&args);
        assert_eq!(analysis.query_values, [args[2].as_str()]);
    }

    #[test]
    fn query_file_stdin_and_repeated_operands_preserve_order() {
        let args = strings(&[
            "sql",
            "-q",
            "SELECT 1",
            "--query=SHOW TABLES",
            "-f",
            "first.sql",
            "--filename=second.sql",
            "--filename",
            "/dev/stdin",
        ]);
        let analysis = analyze(&args);
        assert_eq!(analysis.query_values, ["SELECT 1", "SHOW TABLES"]);
        assert_eq!(analysis.file_values, ["first.sql", "second.sql"]);
        assert!(analysis.reads_stdin_as_code);

        for stdin_args in [
            strings(&["sql"]),
            strings(&["sql", "-i"]),
            strings(&["sql", "--stdin"]),
            strings(&["sql", "-f-"]),
            strings(&["sql", "--filename=/proc/self/fd/0"]),
        ] {
            assert!(analyze(&stdin_args).reads_stdin_as_code);
        }
    }

    #[test]
    fn global_and_sql_options_preserve_rendering_facts() {
        let args = strings(&[
            "--connection",
            "prod",
            "-Dregion=us-east",
            "sql",
            "--enable-templating=NONE",
            "--retain-comments",
            "--local-only",
            "--format",
            "JSON_EXT",
            "-qSELECT 1",
        ]);
        let analysis = analyze(&args);
        assert_eq!(analysis.query_values, ["SELECT 1"]);
        assert!(analysis.local_only);
        assert!(analysis.retain_comments);
        assert_eq!(analysis.templating, SnowflakeTemplating::Disabled);
        assert_eq!(analysis.unverified_reason, None);

        for non_sql in [
            strings(&["--version"]),
            strings(&["-V"]),
            strings(&["connection", "list"]),
            strings(&["--connection", "sql", "connection", "list"]),
            strings(&["sql", "--help"]),
        ] {
            assert!(!analyze(&non_sql).is_sql_command());
        }
    }

    #[test]
    fn ambiguous_or_incomplete_argv_fails_closed() {
        for args in [
            strings(&["sql", "--query"]),
            strings(&["sql", "--filename"]),
            strings(&["sql", "--future-option", "value"]),
            strings(&["sql", "--"]),
            strings(&["sql", "unexpected.sql"]),
            strings(&["--future-global", "value", "sql", "-q", "SELECT 1"]),
        ] {
            assert!(
                analyze(&args).unverified_reason.is_some(),
                "ambiguous argv must fail closed: {args:?}"
            );
        }
    }
}
