//! Pack-owned analysis for Snowflake CLI arguments and resolved SQL payloads.
use super::snowflake::{SnowflakeTemplating, UNEXPECTED_POSITIONAL_REASON};
use crate::allowlist::{AllowlistHit, AllowlistLayer};
use crate::packs::{AnalyzeArgs, DestructivePattern, Pack, Severity, extract_match_preview};
use crate::perf::Deadline;
use std::ops::Range;

/// Pack-owned Snowflake CLI analyzer.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SnowflakeAnalyzer;

/// One registered Snowflake finding with its owned payload facts.
#[derive(Debug, Clone)]
pub(crate) struct SnowflakeFinding<'pack> {
    pub(crate) pattern: &'pack DestructivePattern,
    pub(crate) statement_span: Range<usize>,
    pub(crate) preview: String,
}

/// Owned allowlist evidence retained across the analyzer boundary.
#[derive(Debug, Clone)]
pub(crate) struct SnowflakeAllowlistEvidence<'pack> {
    pub(crate) finding: SnowflakeFinding<'pack>,
    pub(crate) layer: AllowlistLayer,
    pub(crate) reason: String,
}

/// Evaluator-neutral result of interpreting one resolved Snowflake SQL payload.
#[derive(Debug)]
pub(crate) enum SnowflakeAnalysisOutcome<'pack> {
    Safe,
    Deny {
        selected: SnowflakeFinding<'pack>,
        finding_count: usize,
        unallowlisted_count: usize,
        summary: String,
        first_allowlisted: Option<SnowflakeAllowlistEvidence<'pack>>,
    },
    AllowlistedOnly {
        first_allowlisted: SnowflakeAllowlistEvidence<'pack>,
        finding_count: usize,
        summary: String,
    },
    Unverified {
        reason: String,
        first_allowlisted: Option<SnowflakeAllowlistEvidence<'pack>>,
    },
    Indeterminate {
        first_allowlisted: Option<SnowflakeAllowlistEvidence<'pack>>,
    },
}

impl SnowflakeAnalyzer {
    pub(crate) fn analyze_resolved_payload<'pack, 'allowlist>(
        &self,
        pack: &'pack Pack,
        payload: &str,
        templating: SnowflakeTemplating,
        retain_comments: bool,
        allowlist_lookup: impl FnMut(&str) -> Option<AllowlistHit<'allowlist>>,
        deadline: Option<&Deadline>,
    ) -> SnowflakeAnalysisOutcome<'pack> {
        self.analyze_resolved_payload_with(
            pack,
            payload,
            templating,
            retain_comments,
            allowlist_lookup,
            super::snowflake::scan_sql_report_with_options,
            || deadline.is_some_and(Deadline::is_exceeded),
        )
    }

    fn analyze_resolved_payload_with<'pack, 'allowlist, Scan, Checkpoint>(
        &self,
        pack: &'pack Pack,
        payload: &str,
        templating: SnowflakeTemplating,
        retain_comments: bool,
        mut allowlist_lookup: impl FnMut(&str) -> Option<AllowlistHit<'allowlist>>,
        mut scan: Scan,
        mut checkpoint_exhausted: Checkpoint,
    ) -> SnowflakeAnalysisOutcome<'pack>
    where
        Scan: FnMut(&str, SnowflakeTemplating, bool) -> super::snowflake::SnowflakeSqlReportScan,
        Checkpoint: FnMut() -> bool,
    {
        if checkpoint_exhausted() {
            return SnowflakeAnalysisOutcome::Indeterminate {
                first_allowlisted: None,
            };
        }

        let scan_result = scan(payload, templating, retain_comments);
        if checkpoint_exhausted() {
            return SnowflakeAnalysisOutcome::Indeterminate {
                first_allowlisted: None,
            };
        }

        let report = match scan_result {
            super::snowflake::SnowflakeSqlReportScan::Safe => {
                return SnowflakeAnalysisOutcome::Safe;
            }
            super::snowflake::SnowflakeSqlReportScan::Unverified(error) => {
                return SnowflakeAnalysisOutcome::Unverified {
                    reason: error.reason,
                    first_allowlisted: None,
                };
            }
            super::snowflake::SnowflakeSqlReportScan::Match(report) => report,
        };

        if let Some(reason) = invalid_report_reason(&report) {
            return SnowflakeAnalysisOutcome::Unverified {
                reason: reason.to_string(),
                first_allowlisted: None,
            };
        }

        let finding_count = report.findings.len();
        let mut first_allowlisted = None;
        let mut unallowlisted = Vec::with_capacity(finding_count);
        let mut summaries = Vec::with_capacity(finding_count);
        for finding in &report.findings {
            if checkpoint_exhausted() {
                return SnowflakeAnalysisOutcome::Indeterminate { first_allowlisted };
            }

            if payload.get(finding.statement_span.clone()).is_none() {
                return SnowflakeAnalysisOutcome::Unverified {
                    reason: "the Snowflake semantic scanner returned an invalid statement span"
                        .to_string(),
                    first_allowlisted,
                };
            }
            let Some(pattern) = pack
                .destructive_patterns
                .iter()
                .find(|pattern| pattern.name == Some(finding.pattern_name))
            else {
                return SnowflakeAnalysisOutcome::Unverified {
                    reason: "the Snowflake semantic scanner returned an unregistered rule"
                        .to_string(),
                    first_allowlisted,
                };
            };

            let pattern_name = pattern.name.unwrap_or("unnamed");
            let allowlist_hit = allowlist_lookup(pattern_name);
            let summary_preview = extract_match_preview(payload, finding.statement_span.clone())
                .replace(['\r', '\n'], " ");
            let status = if allowlist_hit.is_some() {
                " (allowlisted)"
            } else {
                ""
            };
            summaries.push(format!(
                "- bytes {}..{} `{pattern_name}`{status}: {summary_preview}",
                finding.statement_span.start, finding.statement_span.end
            ));

            if let Some(hit) = allowlist_hit {
                if first_allowlisted.is_none() {
                    first_allowlisted = Some(SnowflakeAllowlistEvidence {
                        finding: SnowflakeFinding {
                            pattern,
                            statement_span: finding.statement_span.clone(),
                            preview: summary_preview,
                        },
                        layer: hit.layer,
                        reason: hit.entry.reason.clone(),
                    });
                }
            } else {
                unallowlisted.push(SnowflakeFinding {
                    pattern,
                    statement_span: finding.statement_span.clone(),
                    preview: extract_match_preview(payload, finding.statement_span.clone()),
                });
            }
        }

        let summary_rows = summaries.join("\n");
        if unallowlisted.is_empty() {
            return SnowflakeAnalysisOutcome::AllowlistedOnly {
                first_allowlisted: first_allowlisted
                    .expect("a fully allowlisted nonempty report retains its first evidence"),
                finding_count,
                summary: summary_rows,
            };
        }

        let unallowlisted_count = unallowlisted.len();
        let selected_index = unallowlisted
            .iter()
            .position(|finding| finding_matches_primary(finding, &report.primary))
            .unwrap_or_else(|| {
                unallowlisted
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, finding)| severity_rank(finding.pattern.severity))
                    .map_or(0, |(index, _)| index)
            });
        let selected = unallowlisted.swap_remove(selected_index);
        let summary = format!(
            "{}\n\nSnowflake semantic analysis found {finding_count} guarded statement(s) in source order; {unallowlisted_count} still require approval:\n{summary_rows}",
            selected
                .pattern
                .explanation
                .unwrap_or(selected.pattern.reason),
        );
        SnowflakeAnalysisOutcome::Deny {
            selected,
            finding_count,
            unallowlisted_count,
            summary,
            first_allowlisted,
        }
    }
}

fn invalid_report_reason(report: &super::snowflake::SnowflakeSqlReport) -> Option<&'static str> {
    if report.findings.is_empty() {
        return Some("the Snowflake semantic scanner returned an empty match report");
    }
    if !report.findings.contains(&report.primary) {
        return Some("the Snowflake semantic scanner report omitted its primary finding");
    }
    if report.findings.windows(2).any(|pair| {
        let left = &pair[0].statement_span;
        let right = &pair[1].statement_span;
        (left.start, left.end) > (right.start, right.end)
    }) {
        return Some("the Snowflake semantic scanner returned out-of-order findings");
    }
    None
}

fn finding_matches_primary(
    finding: &SnowflakeFinding<'_>,
    primary: &super::snowflake::SnowflakeSqlMatch,
) -> bool {
    finding.pattern.name == Some(primary.pattern_name)
        && finding.statement_span == primary.statement_span
}

const fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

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
    use super::{
        SnowSqlCliAnalysis, SnowflakeAnalysisOutcome, SnowflakeAnalyzer, SnowflakeTemplating,
    };
    use crate::allowlist::{AllowEntry, AllowSelector, AllowlistHit, AllowlistLayer, RuleId};
    use crate::packs::database::snowflake::{
        SnowflakeSqlError, SnowflakeSqlMatch, SnowflakeSqlReport, SnowflakeSqlReportScan,
    };
    use crate::packs::{AnalyzeArgs, extract_match_preview};
    use std::cell::Cell;
    use std::collections::{HashMap, VecDeque};
    use std::ops::Range;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    fn analyze(args: &[String]) -> SnowSqlCliAnalysis<'_> {
        SnowflakeAnalyzer.analyze_args(args)
    }

    fn assert_analyze_args_impl<T: AnalyzeArgs>() {}

    fn allow_entry(pattern_name: &str, reason: &str) -> AllowEntry {
        AllowEntry {
            selector: AllowSelector::Rule(RuleId {
                pack_id: "database.snowflake".to_string(),
                pattern_name: pattern_name.to_string(),
            }),
            reason: reason.to_string(),
            added_by: None,
            added_at: None,
            expires_at: None,
            ttl: None,
            session: None,
            session_id: None,
            context: None,
            conditions: HashMap::new(),
            environments: Vec::new(),
            paths: None,
            risk_acknowledged: false,
        }
    }

    fn sql_match(pattern_name: &'static str, statement_span: Range<usize>) -> SnowflakeSqlMatch {
        SnowflakeSqlMatch {
            pattern_name,
            statement_span,
        }
    }

    fn report(
        primary: SnowflakeSqlMatch,
        findings: Vec<SnowflakeSqlMatch>,
    ) -> SnowflakeSqlReportScan {
        SnowflakeSqlReportScan::Match(SnowflakeSqlReport { primary, findings })
    }

    fn span_of(payload: &str, needle: &str) -> Range<usize> {
        let start = payload.find(needle).expect("fixture statement");
        start..start + needle.len()
    }

    fn scripted_analysis<'pack>(
        pack: &'pack crate::packs::Pack,
        payload: &str,
        scan: SnowflakeSqlReportScan,
        allowlisted: &[&str],
        entry: &AllowEntry,
        checkpoints: impl IntoIterator<Item = bool>,
        scanner_calls: &Cell<usize>,
        allowlist_calls: &Cell<usize>,
    ) -> SnowflakeAnalysisOutcome<'pack> {
        let mut checkpoints = checkpoints.into_iter();
        SnowflakeAnalyzer.analyze_resolved_payload_with(
            pack,
            payload,
            SnowflakeTemplating::Enabled,
            false,
            |name| {
                allowlist_calls.set(allowlist_calls.get() + 1);
                allowlisted.contains(&name).then_some(AllowlistHit {
                    layer: AllowlistLayer::Project,
                    entry,
                })
            },
            |_, _, _| {
                scanner_calls.set(scanner_calls.get() + 1);
                scan.clone()
            },
            || checkpoints.next().unwrap_or(false),
        )
    }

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

    #[test]
    fn resolved_payload_maps_safe_unverified_and_one_match() {
        let pack = super::super::snowflake::create_pack();
        let entry = allow_entry("drop-table", "reviewed fixture");

        assert!(matches!(
            SnowflakeAnalyzer.analyze_resolved_payload(
                &pack,
                "SELECT 1",
                SnowflakeTemplating::Enabled,
                false,
                |_| None,
                None,
            ),
            SnowflakeAnalysisOutcome::Safe
        ));
        assert!(matches!(
            SnowflakeAnalyzer.analyze_resolved_payload(
                &pack,
                "SELECT '<% inert when disabled %>'",
                SnowflakeTemplating::Disabled,
                false,
                |_| None,
                None,
            ),
            SnowflakeAnalysisOutcome::Safe
        ));
        assert!(matches!(
            SnowflakeAnalyzer.analyze_resolved_payload(
                &pack,
                "-- {{ rendered_value }}\nSELECT 1",
                SnowflakeTemplating::Enabled,
                true,
                |_| None,
                None,
            ),
            SnowflakeAnalysisOutcome::Unverified { .. }
        ));

        match SnowflakeAnalyzer.analyze_resolved_payload(
            &pack,
            "SELECT 'unterminated",
            SnowflakeTemplating::Enabled,
            false,
            |_| None,
            None,
        ) {
            SnowflakeAnalysisOutcome::Unverified { reason, .. } => {
                assert!(!reason.is_empty());
            }
            outcome => panic!("expected unverified payload, got {outcome:?}"),
        }

        let payload = "DROP TABLE prod.events";
        match SnowflakeAnalyzer.analyze_resolved_payload(
            &pack,
            payload,
            SnowflakeTemplating::Enabled,
            false,
            |_| None,
            None,
        ) {
            SnowflakeAnalysisOutcome::Deny {
                selected,
                finding_count,
                unallowlisted_count,
                summary,
                first_allowlisted,
            } => {
                assert_eq!(selected.pattern.name, Some("drop-table"));
                assert_eq!(selected.statement_span, 0..payload.len());
                assert_eq!(selected.preview, payload);
                assert_eq!(finding_count, 1);
                assert_eq!(unallowlisted_count, 1);
                assert!(summary.contains("`drop-table`"));
                assert!(first_allowlisted.is_none());
            }
            outcome => panic!("expected denial, got {outcome:?}"),
        }

        let owned = SnowflakeAnalyzer.analyze_resolved_payload(
            &pack,
            payload,
            SnowflakeTemplating::Enabled,
            false,
            |name| {
                (name == "drop-table").then_some(AllowlistHit {
                    layer: AllowlistLayer::Project,
                    entry: &entry,
                })
            },
            None,
        );
        drop(entry);
        match owned {
            SnowflakeAnalysisOutcome::AllowlistedOnly {
                first_allowlisted, ..
            } => assert_eq!(first_allowlisted.reason, "reviewed fixture"),
            outcome => panic!("expected owned allowlist evidence, got {outcome:?}"),
        }
    }

    #[test]
    fn report_fold_preserves_primary_then_last_equal_severity_selection() {
        let pack = super::super::snowflake::create_pack();
        let payload = "DROP TABLE a;\nDELETE FROM b;\nTRUNCATE TABLE c";
        let drop_table = sql_match("drop-table", span_of(payload, "DROP TABLE a"));
        let delete_all = sql_match("delete-all", span_of(payload, "DELETE FROM b"));
        let truncate = sql_match("truncate-table", span_of(payload, "TRUNCATE TABLE c"));
        let expected_fallback_span = truncate.statement_span.clone();
        let scan = report(
            drop_table.clone(),
            vec![drop_table.clone(), delete_all.clone(), truncate.clone()],
        );
        let entry = allow_entry("drop-table", "primary reviewed");
        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);

        let outcome = scripted_analysis(
            &pack,
            payload,
            scan.clone(),
            &[],
            &entry,
            [false; 5],
            &scanner_calls,
            &allowlist_calls,
        );
        match outcome {
            SnowflakeAnalysisOutcome::Deny { selected, .. } => {
                assert_eq!(selected.pattern.name, Some("drop-table"));
            }
            outcome => panic!("expected primary denial, got {outcome:?}"),
        }
        assert_eq!(scanner_calls.get(), 1);
        assert_eq!(allowlist_calls.get(), 3);

        scanner_calls.set(0);
        allowlist_calls.set(0);
        let outcome = scripted_analysis(
            &pack,
            payload,
            scan,
            &["drop-table"],
            &entry,
            [false; 5],
            &scanner_calls,
            &allowlist_calls,
        );
        match outcome {
            SnowflakeAnalysisOutcome::Deny {
                selected,
                first_allowlisted: Some(first),
                summary,
                ..
            } => {
                assert_eq!(selected.pattern.name, Some("truncate-table"));
                assert_eq!(selected.statement_span, expected_fallback_span);
                assert_eq!(first.finding.pattern.name, Some("drop-table"));
                assert!(
                    summary.starts_with(
                        selected
                            .pattern
                            .explanation
                            .expect("registered explanation")
                    )
                );
                assert!(summary.contains("`drop-table` (allowlisted)"));
            }
            outcome => panic!("expected remaining denial, got {outcome:?}"),
        }
    }

    #[test]
    fn all_allowlisted_findings_retain_first_evidence_and_source_summary() {
        let pack = super::super::snowflake::create_pack();
        let payload = "DROP TABLE a;\nDELETE FROM b";
        let first = sql_match("drop-table", span_of(payload, "DROP TABLE a"));
        let second = sql_match("delete-all", span_of(payload, "DELETE FROM b"));
        let entry = allow_entry("drop-table", "approved batch");
        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);
        match scripted_analysis(
            &pack,
            payload,
            report(first.clone(), vec![first, second]),
            &["drop-table", "delete-all"],
            &entry,
            [false; 4],
            &scanner_calls,
            &allowlist_calls,
        ) {
            SnowflakeAnalysisOutcome::AllowlistedOnly {
                first_allowlisted,
                finding_count,
                summary,
            } => {
                assert_eq!(first_allowlisted.finding.pattern.name, Some("drop-table"));
                assert_eq!(first_allowlisted.layer, AllowlistLayer::Project);
                assert_eq!(finding_count, 2);
                assert_eq!(summary.matches("(allowlisted)").count(), 2);
            }
            outcome => panic!("expected all-allowlisted outcome, got {outcome:?}"),
        }
        assert_eq!(allowlist_calls.get(), 2);
    }

    #[test]
    fn malformed_reports_fail_closed_without_panicking_or_reordering() {
        let pack = super::super::snowflake::create_pack();
        let payload = "DROP TABLE a; DELETE FROM b";
        let first = sql_match("drop-table", span_of(payload, "DROP TABLE a"));
        let second = sql_match("delete-all", span_of(payload, "DELETE FROM b"));
        let entry = allow_entry("drop-table", "fixture");

        let malformed = [
            report(first.clone(), Vec::new()),
            report(first.clone(), vec![second.clone()]),
            report(first.clone(), vec![second.clone(), first.clone()]),
            report(first.clone(), vec![sql_match("drop-table", 1..2)]),
            report(
                first.clone(),
                vec![sql_match("not-registered", first.statement_span.clone())],
            ),
        ];
        for scan in malformed {
            let scanner_calls = Cell::new(0);
            let allowlist_calls = Cell::new(0);
            assert!(matches!(
                scripted_analysis(
                    &pack,
                    payload,
                    scan,
                    &[],
                    &entry,
                    [false; 5],
                    &scanner_calls,
                    &allowlist_calls,
                ),
                SnowflakeAnalysisOutcome::Unverified { .. }
            ));
        }

        let equal_span = first.statement_span.clone();
        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);
        let outcome = scripted_analysis(
            &pack,
            payload,
            report(
                first.clone(),
                vec![
                    first,
                    sql_match("delete-all", equal_span.clone()),
                    sql_match("truncate-table", equal_span),
                ],
            ),
            &[],
            &entry,
            [false; 5],
            &scanner_calls,
            &allowlist_calls,
        );
        let SnowflakeAnalysisOutcome::Deny { summary, .. } = outcome else {
            panic!("equal-position report must remain valid");
        };
        let drop_at = summary.find("`drop-table`").unwrap();
        let delete_at = summary.find("`delete-all`").unwrap();
        let truncate_at = summary.find("`truncate-table`").unwrap();
        assert!(drop_at < delete_at && delete_at < truncate_at);

        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);
        assert!(matches!(
            scripted_analysis(
                &pack,
                "日",
                report(
                    sql_match("drop-table", 1..2),
                    vec![sql_match("drop-table", 1..2)],
                ),
                &[],
                &entry,
                [false; 3],
                &scanner_calls,
                &allowlist_calls,
            ),
            SnowflakeAnalysisOutcome::Unverified { .. }
        ));

        let unregistered = sql_match("not-registered", 0..payload.len());
        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);
        match scripted_analysis(
            &pack,
            payload,
            report(unregistered.clone(), vec![unregistered]),
            &[],
            &entry,
            [false; 3],
            &scanner_calls,
            &allowlist_calls,
        ) {
            SnowflakeAnalysisOutcome::Unverified {
                reason,
                first_allowlisted,
            } => {
                assert!(reason.contains("unregistered rule"));
                assert!(first_allowlisted.is_none());
            }
            outcome => panic!("unregistered rule must fail closed, got {outcome:?}"),
        }

        let valid = sql_match("drop-table", span_of(payload, "DROP TABLE a"));
        let invalid = sql_match("not-registered", span_of(payload, "DELETE FROM b"));
        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);
        match scripted_analysis(
            &pack,
            payload,
            report(valid.clone(), vec![valid, invalid]),
            &["drop-table"],
            &entry,
            [false; 4],
            &scanner_calls,
            &allowlist_calls,
        ) {
            SnowflakeAnalysisOutcome::Unverified {
                first_allowlisted: Some(evidence),
                ..
            } => assert_eq!(evidence.finding.pattern.name, Some("drop-table")),
            outcome => panic!("late invalid rule must retain evidence, got {outcome:?}"),
        }
    }

    #[test]
    fn preview_contract_is_utf8_safe_bounded_and_context_sensitive() {
        let exact = "x".repeat(80);
        assert_eq!(extract_match_preview(&exact, 0..exact.len()), exact);
        let long = "x".repeat(81);
        assert_eq!(
            extract_match_preview(&long, 0..long.len()),
            format!("{}...", "x".repeat(77))
        );
        let unicode = "日".repeat(81);
        assert_eq!(
            extract_match_preview(&unicode, 0..unicode.len()),
            format!("{}...", "日".repeat(77))
        );

        let pack = super::super::snowflake::create_pack();
        let payload = format!("{}\r\nTAIL", "x".repeat(75));
        let finding = sql_match("drop-table", 0..payload.len());
        let entry = allow_entry("drop-table", "reviewed");
        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);
        let scan = report(finding.clone(), vec![finding]);
        match scripted_analysis(
            &pack,
            &payload,
            scan.clone(),
            &[],
            &entry,
            [false; 3],
            &scanner_calls,
            &allowlist_calls,
        ) {
            SnowflakeAnalysisOutcome::Deny {
                selected, summary, ..
            } => {
                assert!(selected.preview.contains("\r\n"));
                let summary_row = summary.lines().last().expect("summary row");
                assert!(!summary_row.contains(['\r', '\n']));
                assert!(selected.preview.ends_with("..."));
            }
            outcome => panic!("expected denial preview, got {outcome:?}"),
        }

        scanner_calls.set(0);
        allowlist_calls.set(0);
        match scripted_analysis(
            &pack,
            &payload,
            scan,
            &["drop-table"],
            &entry,
            [false; 3],
            &scanner_calls,
            &allowlist_calls,
        ) {
            SnowflakeAnalysisOutcome::AllowlistedOnly {
                first_allowlisted,
                summary,
                ..
            } => {
                assert!(!first_allowlisted.finding.preview.contains(['\r', '\n']));
                assert!(!summary.contains(['\r', '\n']));
            }
            outcome => panic!("expected flattened allowlist preview, got {outcome:?}"),
        }
    }

    #[test]
    fn deadline_checkpoints_bound_scanning_and_preserve_owned_evidence() {
        let pack = super::super::snowflake::create_pack();
        let payload = "DROP TABLE a; DELETE FROM b";
        let first = sql_match("drop-table", span_of(payload, "DROP TABLE a"));
        let second = sql_match("delete-all", span_of(payload, "DELETE FROM b"));
        let scan = report(first.clone(), vec![first, second]);
        let entry = allow_entry("drop-table", "approved first finding");

        for (checkpoints, expected_scans, expected_lookups) in [
            (VecDeque::from([true]), 0, 0),
            (VecDeque::from([false, true]), 1, 0),
            (VecDeque::from([false, false, true]), 1, 0),
        ] {
            let scanner_calls = Cell::new(0);
            let allowlist_calls = Cell::new(0);
            assert!(matches!(
                scripted_analysis(
                    &pack,
                    payload,
                    scan.clone(),
                    &["drop-table"],
                    &entry,
                    checkpoints,
                    &scanner_calls,
                    &allowlist_calls,
                ),
                SnowflakeAnalysisOutcome::Indeterminate {
                    first_allowlisted: None
                }
            ));
            assert_eq!(scanner_calls.get(), expected_scans);
            assert_eq!(allowlist_calls.get(), expected_lookups);
        }

        let scanner_calls = Cell::new(0);
        let allowlist_calls = Cell::new(0);
        match scripted_analysis(
            &pack,
            payload,
            scan,
            &["drop-table"],
            &entry,
            [false, false, false, true],
            &scanner_calls,
            &allowlist_calls,
        ) {
            SnowflakeAnalysisOutcome::Indeterminate {
                first_allowlisted: Some(evidence),
            } => {
                assert_eq!(evidence.reason, "approved first finding");
                assert_eq!(evidence.finding.pattern.name, Some("drop-table"));
            }
            outcome => panic!("expected mid-fold indeterminate, got {outcome:?}"),
        }
        assert_eq!(scanner_calls.get(), 1);
        assert_eq!(allowlist_calls.get(), 1);
    }

    #[test]
    fn injected_scanner_safe_and_unverified_still_use_post_scan_checkpoint() {
        let pack = super::super::snowflake::create_pack();
        let entry = allow_entry("drop-table", "fixture");
        for scan in [
            SnowflakeSqlReportScan::Safe,
            SnowflakeSqlReportScan::Unverified(SnowflakeSqlError {
                reason: "fixture ambiguity".to_string(),
            }),
        ] {
            let scanner_calls = Cell::new(0);
            let allowlist_calls = Cell::new(0);
            assert!(matches!(
                scripted_analysis(
                    &pack,
                    "SELECT 1",
                    scan,
                    &[],
                    &entry,
                    [false, true],
                    &scanner_calls,
                    &allowlist_calls,
                ),
                SnowflakeAnalysisOutcome::Indeterminate { .. }
            ));
            assert_eq!(scanner_calls.get(), 1);
        }
    }
}
