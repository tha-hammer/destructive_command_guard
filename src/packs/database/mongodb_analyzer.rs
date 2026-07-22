//! MongoDB/mongosh command-line argument and nested `load()` analysis.

use std::path::Path;

use super::{
    NestedReference, NestedReferenceScan, NestedReferenceScanError, file_path_may_read_stdin,
};
use crate::packs::AnalyzeArgs;

#[derive(Debug, Default)]
pub(crate) struct MongoCliAnalysis<'args> {
    pub(crate) code_values: Vec<&'args str>,
    pub(crate) file_values: Vec<&'args str>,
    pub(crate) reads_stdin_as_code: bool,
    pub(crate) has_unverified_file_source: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct MongoCliAnalyzer;

impl AnalyzeArgs for MongoCliAnalyzer {
    type Analysis<'args> = MongoCliAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        const VALUE_OPTIONS: &[&str] = &[
            "apiVersion",
            "authenticationDatabase",
            "authenticationMechanism",
            "awsAccessKeyId",
            "awsSecretAccessKey",
            "awsSessionToken",
            "browser",
            "cryptSharedLibPath",
            "gssapiServiceName",
            "host",
            "keyVaultNamespace",
            "port",
            "sspiHostnameCanonicalization",
            "tlsCAFile",
            "tlsCRLFile",
            "tlsCertificateKeyFile",
            "tlsCertificateKeyFilePassword",
            "tlsCertificateSelector",
            "tlsDisabledProtocols",
            "username",
        ];
        const FLAG_OPTIONS: &[&str] = &[
            "apiDeprecationErrors",
            "apiStrict",
            "nodb",
            "no-browser",
            "no-quiet",
            "norc",
            "oidcDumpTokens",
            "oidcIdTokenAsAccessToken",
            "oidcNoNonce",
            "oidcTrustedEndpoint",
            "quiet",
            "retryWrites",
            "skipStartupWarnings",
            "tls",
            "tlsAllowInvalidCertificates",
            "tlsAllowInvalidHostnames",
            "tlsUseSystemCA",
            "verbose",
        ];

        let mut analysis = MongoCliAnalysis::default();
        let mut positionals = Vec::new();
        let mut shell_after_program = false;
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
                positionals.push(arg.as_str());
                index += 1;
                continue;
            }
            if matches!(arg.as_str(), "--help" | "-h" | "--version" | "--build-info") {
                return MongoCliAnalysis::default();
            }
            if arg == "--shell" {
                shell_after_program = true;
                index += 1;
                continue;
            }

            if let Some(long) = arg.strip_prefix("--") {
                let (name, attached) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                if matches!(name, "eval" | "file") {
                    let value = if let Some(value) = attached {
                        value
                    } else if let Some(value) = args.get(index + 1) {
                        index += 1;
                        value
                    } else {
                        analysis.reads_stdin_as_code = true;
                        return analysis;
                    };
                    if name == "eval" {
                        analysis.code_values.push(value);
                    } else {
                        analysis.file_values.push(value);
                    }
                    index += 1;
                    continue;
                }
                if matches!(name, "json" | "oidcFlows" | "oidcRedirectUri") {
                    // These options accept attached values (`--json=relaxed`) but
                    // their bare forms do not consume a following option.
                    index += 1;
                    continue;
                }
                if name == "password" {
                    if attached.is_none()
                        && args
                            .get(index + 1)
                            .is_some_and(|value| !value.starts_with('-'))
                    {
                        index += 1;
                    }
                    index += 1;
                    continue;
                }
                if VALUE_OPTIONS.contains(&name) {
                    if attached.is_none() {
                        if args.get(index + 1).is_none() {
                            analysis.reads_stdin_as_code = true;
                            return analysis;
                        }
                        index += 1;
                    }
                    index += 1;
                    continue;
                }
                if FLAG_OPTIONS.contains(&name) {
                    index += 1;
                    continue;
                }
            } else if let Some(short) = arg.strip_prefix('-') {
                let mut chars = short.chars();
                let option = chars.next().unwrap_or_default();
                let attached = chars.as_str();
                if option == 'f' {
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
                    analysis.file_values.push(value);
                    index += 1;
                    continue;
                }
                if matches!(option, 'p' | 'u') {
                    if attached.is_empty()
                        && args
                            .get(index + 1)
                            .is_some_and(|value| !value.starts_with('-'))
                    {
                        index += 1;
                    }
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

        let positional_index = usize::from(positionals.first().is_some_and(|value| {
            value.starts_with("mongodb://")
                || value.starts_with("mongodb+srv://")
                || !looks_like_javascript_file(value)
        }));
        analysis
            .file_values
            .extend(positionals[positional_index..].iter().copied());
        for &code in &analysis.code_values {
            for include in mongo_load_file_references(code) {
                match include {
                    Some(path) => analysis.file_values.push(path),
                    None => analysis.has_unverified_file_source = true,
                }
            }
        }
        let has_program = !analysis.code_values.is_empty() || !analysis.file_values.is_empty();
        analysis.reads_stdin_as_code = shell_after_program
            || !has_program
            || analysis
                .file_values
                .iter()
                .any(|path| file_path_may_read_stdin(path));
        analysis
    }
}

fn looks_like_javascript_file(value: &str) -> bool {
    Path::new(value).extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case("js")
            || extension.eq_ignore_ascii_case("mjs")
            || extension.eq_ignore_ascii_case("cjs")
            || extension.eq_ignore_ascii_case("mongodb")
    })
}

fn mongo_load_file_references(code: &str) -> Vec<Option<&str>> {
    let mut references = Vec::new();
    if (code.contains("globalThis[") || code.contains("this[")) && code.contains("load") {
        references.push(None);
    }
    let bytes = code.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'/') {
            index = javascript_line_comment_end(code, index + 2);
            continue;
        }
        if bytes[index] == b'/'
            && bytes.get(index + 1) != Some(&b'*')
            && javascript_regex_can_start(code, index)
        {
            let Some(end) = skip_javascript_regex(code, index) else {
                references.push(None);
                break;
            };
            index = end;
            continue;
        }
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
            let body_start = index + 2;
            match code[body_start..].find("*/") {
                Some(offset) => {
                    index = body_start + offset + 2;
                }
                None => {
                    index = bytes.len();
                }
            }
            continue;
        }
        if matches!(bytes[index], b'\'' | b'"' | b'`') {
            let start = index;
            index = skip_javascript_string(code, index).unwrap_or(bytes.len());
            if bytes[start] == b'`'
                && code[start..index].contains("${")
                && ["load", "\\u", "eval", "Function", "globalThis", "this["]
                    .iter()
                    .any(|marker| code[start..index].contains(marker))
            {
                references.push(None);
            }
            continue;
        }
        if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&b'u') {
            references.push(None);
            index += 2;
            continue;
        }
        if bytes[index].is_ascii_alphabetic() || matches!(bytes[index], b'_' | b'$') {
            let start = index;
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'_' | b'$'))
            {
                index += 1;
            }
            let identifier = &code[start..index];
            if matches!(identifier, "eval" | "Function") {
                if skip_javascript_trivia(code, index)
                    .is_some_and(|open| bytes.get(open) == Some(&b'('))
                {
                    references.push(None);
                }
                continue;
            }
            if identifier != "load" {
                continue;
            }
            let Some(open) = skip_javascript_trivia(code, index) else {
                references.push(None);
                break;
            };
            if bytes.get(open) != Some(&b'(') {
                references.push(None);
                index = open.saturating_add(1);
                continue;
            }
            let Some(value_start) = skip_javascript_trivia(code, open + 1) else {
                references.push(None);
                break;
            };
            let Some(quote @ (b'\'' | b'"')) = bytes.get(value_start).copied() else {
                references.push(None);
                index = open + 1;
                continue;
            };
            let content_start = value_start + 1;
            let mut cursor = content_start;
            let mut escaped = false;
            while cursor < bytes.len() && bytes[cursor] != quote {
                if bytes[cursor] == b'\\' {
                    escaped = true;
                    let Some(next) = code[cursor + 1..].chars().next() else {
                        references.push(None);
                        return references;
                    };
                    cursor += 1 + next.len_utf8();
                } else {
                    let Some(ch) = code[cursor..].chars().next() else {
                        break;
                    };
                    cursor += ch.len_utf8();
                }
            }
            if cursor >= bytes.len() {
                references.push(None);
                break;
            }
            let Some(close) = skip_javascript_trivia(code, cursor + 1) else {
                references.push(None);
                break;
            };
            if escaped || bytes.get(close) != Some(&b')') {
                references.push(None);
            } else {
                references.push(Some(&code[content_start..cursor]));
            }
            index = close.saturating_add(1);
            continue;
        }
        let Some(ch) = code[index..].chars().next() else {
            break;
        };
        index += ch.len_utf8();
    }
    references
}

fn skip_javascript_string(code: &str, start: usize) -> Option<usize> {
    let bytes = code.as_bytes();
    let quote = *bytes.get(start)?;
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            let next = code[index + 1..].chars().next()?;
            index += 1 + next.len_utf8();
            continue;
        }
        if bytes[index] == quote {
            return Some(index + 1);
        }
        let ch = code[index..].chars().next()?;
        index += ch.len_utf8();
    }
    None
}

fn javascript_regex_can_start(code: &str, slash: usize) -> bool {
    let prefix = code[..slash].trim_end();
    let Some(last) = prefix.chars().next_back() else {
        return true;
    };
    if matches!(
        last,
        '(' | '['
            | '{'
            | '='
            | ','
            | ':'
            | ';'
            | '!'
            | '&'
            | '|'
            | '?'
            | '+'
            | '-'
            | '*'
            | '%'
            | '^'
            | '~'
            | '<'
            | '>'
    ) {
        return true;
    }
    let word_start = prefix
        .rfind(|ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '_' | '$'))
        .map_or(0, |index| index + 1);
    matches!(
        &prefix[word_start..],
        "return"
            | "throw"
            | "case"
            | "delete"
            | "void"
            | "typeof"
            | "yield"
            | "await"
            | "else"
            | "do"
            | "in"
            | "instanceof"
            | "new"
    )
}

fn skip_javascript_regex(code: &str, start: usize) -> Option<usize> {
    let bytes = code.as_bytes();
    let mut index = start + 1;
    let mut in_class = false;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            let next = code[index + 1..].chars().next()?;
            index += 1 + next.len_utf8();
            continue;
        }
        if bytes[index] == b'[' {
            in_class = true;
            index += 1;
            continue;
        }
        if bytes[index] == b']' {
            in_class = false;
            index += 1;
            continue;
        }
        if bytes[index] == b'/' && !in_class {
            index += 1;
            while bytes.get(index).is_some_and(u8::is_ascii_alphabetic) {
                index += 1;
            }
            return Some(index);
        }
        if matches!(bytes[index], b'\n' | b'\r') {
            return None;
        }
        let ch = code[index..].chars().next()?;
        if matches!(ch, '\u{2028}' | '\u{2029}') {
            return None;
        }
        index += ch.len_utf8();
    }
    None
}

fn skip_javascript_trivia(code: &str, mut index: usize) -> Option<usize> {
    let bytes = code.as_bytes();
    loop {
        while let Some(ch) = code[index..].chars().next() {
            if !ch.is_whitespace() && ch != '\u{feff}' {
                break;
            }
            index += ch.len_utf8();
        }
        if bytes.get(index) == Some(&b'/') && bytes.get(index + 1) == Some(&b'/') {
            index = javascript_line_comment_end(code, index + 2);
            continue;
        }
        if bytes.get(index) == Some(&b'/') && bytes.get(index + 1) == Some(&b'*') {
            let end = code[index + 2..].find("*/")?;
            index += 2 + end + 2;
            continue;
        }
        return Some(index);
    }
}

fn javascript_line_comment_end(code: &str, start: usize) -> usize {
    code[start..]
        .char_indices()
        .find(|(_, ch)| matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
        .map_or(code.len(), |(offset, ch)| start + offset + ch.len_utf8())
}

pub(crate) fn scan_nested_references(payload: &str) -> NestedReferenceScan<'_> {
    let mut references = Vec::new();
    for reference in mongo_load_file_references(payload) {
        let Some(path) = reference else {
            return Err(NestedReferenceScanError::MongoLoadNotStatic);
        };
        references.push(NestedReference {
            path,
            relative_to_parent: false,
            deferred_error: None,
        });
    }
    Ok(references)
}

#[cfg(test)]
mod tests {
    use super::{MongoCliAnalyzer, scan_nested_references};
    use crate::packs::AnalyzeArgs;

    type Analysis = (Vec<String>, Vec<String>, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let analysis = MongoCliAnalyzer.analyze_args(&args);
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
    fn mongo_cli_analyzer_implements_the_shared_borrowing_port() {
        fn assert_analyze_args_impl<T: AnalyzeArgs>() {}

        assert_analyze_args_impl::<MongoCliAnalyzer>();
        let args = args(&["--eval", "db.users.find({})"]);
        let analysis = MongoCliAnalyzer.analyze_args(&args);
        assert_eq!(analysis.code_values[0], args[1]);
    }

    #[test]
    #[ignore = "release-mode diagnostic benchmark"]
    fn database_analyzer_latency_profile() {
        const RUNS: u128 = 250_000;
        let cases = [
            ("mongo_inline", args(&["--eval", "db.users.drop()"])),
            ("mongo_file", args(&["/tmp/danger.mongodb"])),
            ("mongo_stdin", args(&[])),
        ];

        for (case_id, args) in cases {
            let started = std::time::Instant::now();
            for _ in 0..RUNS {
                std::hint::black_box(MongoCliAnalyzer.analyze_args(std::hint::black_box(&args)));
            }
            let elapsed = started.elapsed();
            eprintln!(
                "{case_id}: {} ns/iteration ({RUNS} iterations)",
                elapsed.as_nanos() / RUNS
            );
        }
    }

    #[test]
    fn eval_file_and_shell_forms_preserve_code_file_and_stdin_facts() {
        for values in [
            &["--eval", "db.users.drop()"][..],
            &["--eval=db.users.drop()"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec!["db.users.drop()".to_owned()], vec![], false, false),
                "eval form {values:?}"
            );
        }
        for values in [
            &["--file", "danger.js"][..],
            &["--file=danger.js"][..],
            &["-f", "danger.js"][..],
            &["-fdanger.js"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec![], vec!["danger.js".to_owned()], false, false),
                "file form {values:?}"
            );
        }
        assert_eq!(
            analyze(&["--file", "danger.js", "--shell"]),
            (vec![], vec!["danger.js".to_owned()], true, false)
        );
    }

    #[test]
    fn positional_connection_and_program_operands_keep_their_existing_roles() {
        for connection in [
            "app",
            "mongodb://localhost/app",
            "mongodb+srv://cluster/app",
        ] {
            assert_eq!(
                analyze(&[connection]),
                (vec![], vec![], true, false),
                "connection operand {connection}"
            );
        }
        for program in ["danger.js", "danger.mjs", "danger.cjs", "danger.mongodb"] {
            assert_eq!(
                analyze(&[program]),
                (vec![], vec![program.to_owned()], false, false),
                "program operand {program}"
            );
        }
        assert_eq!(
            analyze(&["mongodb://localhost/app", "first.js", "second.js"]),
            (
                vec![],
                vec!["first.js".to_owned(), "second.js".to_owned()],
                false,
                false,
            )
        );
    }

    #[test]
    fn recognized_option_arities_and_optional_credentials_do_not_become_javascript() {
        for values in [
            &["--host", "localhost", "--eval", "db.users.find({})"][..],
            &["--port=27017", "--eval", "db.users.find({})"][..],
            &["--username", "alice", "--eval", "db.users.find({})"][..],
            &["--password=secret", "--eval", "db.users.find({})"][..],
            &["--password", "secret", "--eval", "db.users.find({})"][..],
            &["-psecret", "--eval", "db.users.find({})"][..],
            &["-u", "alice", "--eval", "db.users.find({})"][..],
            &["--json", "--eval", "db.users.find({})"][..],
            &["--json=relaxed", "--eval", "db.users.find({})"][..],
            &["--quiet", "--eval", "db.users.find({})"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec!["db.users.find({})".to_owned()], vec![], false, false),
                "recognized option form {values:?}"
            );
        }
    }

    #[test]
    fn bare_unknown_missing_and_terminated_options_remain_conservative() {
        assert_eq!(analyze(&[]), (vec![], vec![], true, false));
        assert_eq!(
            analyze(&["--future", "operand", "--eval", "db.users.drop()"]),
            (
                vec![
                    "--future".to_owned(),
                    "operand".to_owned(),
                    "--eval".to_owned(),
                    "db.users.drop()".to_owned(),
                ],
                vec![],
                true,
                false,
            )
        );
        for values in [
            &["--eval"][..],
            &["--file"][..],
            &["-f"][..],
            &["--host"][..],
            &["--host", "--eval", "localhost"][..],
        ] {
            assert!(
                analyze(values).2,
                "missing or terminated option stays stdin-capable: {values:?}"
            );
        }
        assert_eq!(
            analyze(&["--", "--eval", "ignored"]),
            (vec![], vec!["ignored".to_owned()], false, false),
            "after --, the first positional remains the connection and the next is a program"
        );
    }

    #[test]
    fn help_and_version_forms_do_not_start_an_executable_session() {
        for values in [
            &["--help"][..],
            &["-h"][..],
            &["--version"][..],
            &["--build-info"][..],
        ] {
            assert_eq!(
                analyze(values),
                (vec![], vec![], false, false),
                "non-executable form {values:?}"
            );
        }
    }

    #[test]
    fn static_loads_are_files_and_computed_loads_are_unverified() {
        assert_eq!(
            analyze(&["--eval", "load('first.js'); load/*guard*/(\"second.js\")",]),
            (
                vec!["load('first.js'); load/*guard*/(\"second.js\")".to_owned()],
                vec!["first.js".to_owned(), "second.js".to_owned()],
                false,
                false,
            )
        );
        for code in [
            "load(path)",
            "load('escaped\\\\path.js')",
            "(load)('child.js')",
            "load.call(null, 'child.js')",
            "globalThis['load']('child.js')",
            "eval(\"load('child.js')\")",
            "Function(\"load('child.js')\")()",
            "`${load('child.js')}`",
            r"lo\u0061d('child.js')",
        ] {
            let analysis = analyze(&["--eval", code]);
            assert!(analysis.3, "computed load must be unverified: {code}");
        }
    }

    #[test]
    fn nested_scanner_excludes_comments_regexes_and_strings() {
        assert_eq!(
            scan("load('first.js');\nload /* gap */ (\"second.js\");"),
            Ok(vec![
                ("first.js".to_owned(), false),
                ("second.js".to_owned(), false),
            ])
        );
        for payload in [
            "/* load('comment.js') */ db.users.find({})",
            "// load('comment.js')\ndb.users.find({})",
            "const text = \"load('string.js')\";",
            "/load('regex.js')/.test(value)",
        ] {
            assert_eq!(scan(payload), Ok(vec![]), "inert payload {payload}");
        }
        assert_eq!(
            scan("function f(){ return /x/*load('regex-tail.js') };"),
            Ok(vec![("regex-tail.js".to_owned(), false)]),
            "the regex closes before multiplication, so the following load() is executable"
        );
    }

    #[test]
    fn nested_scanner_preserves_the_exact_dynamic_load_reason() {
        for payload in [
            "load(path)",
            "load('escaped\\\\path.js')",
            "(load)('child.js')",
            "load.call(null, 'child.js')",
            "globalThis['load']('child.js')",
            "eval(\"load('child.js')\")",
            "Function(\"load('child.js')\")()",
            "`${load('child.js')}`",
            r"lo\u0061d('child.js')",
        ] {
            assert_eq!(
                scan(payload),
                Err("a MongoDB load() call does not contain one static quoted path".to_owned()),
                "dynamic payload {payload}"
            );
        }
    }
}
