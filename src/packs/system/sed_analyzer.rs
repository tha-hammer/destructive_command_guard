//! GNU sed command-line and program-language analysis.
//!
//! The three argv passes intentionally remain distinct: sandbox discovery can
//! terminate analysis, expression discovery has positional-program semantics,
//! and file discovery returns only borrowed `-f` operands. Their malformed
//! partial-result behavior is contractual and covered below.

use crate::packs::AnalyzeArgs;

const MAX_SED_ADDRESSES: usize = 2;

pub(crate) const SED_PROGRAM_FILE_ERROR_PREFIX: &str =
    "sed program file cannot be safely inspected: ";
pub(crate) const SED_COMPOUND_PROGRAM_FILE_DETAIL: &str =
    "sed program file is consumed in a compound command and could be modified after inspection";
pub(crate) const SED_NESTED_REASON_PREFIX: &str = "GNU sed executes an embedded shell command: ";

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SedCliAnalyzer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SedCliAnalysis<'args> {
    pub(crate) inline_sources: Vec<SedShellSource>,
    pub(crate) program_files: Vec<&'args str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SedShellSource {
    Static(String),
    Unverified(String),
}

impl AnalyzeArgs for SedCliAnalyzer {
    type Analysis<'args> = SedCliAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        if sed_sandbox_option_is_active(args) {
            return SedCliAnalysis {
                inline_sources: Vec::new(),
                program_files: Vec::new(),
            };
        }

        let inline_sources = sed_expression_scripts(args)
            .into_iter()
            .flat_map(|script| self.analyze_program(&script))
            .collect();
        let program_files = sed_program_files(args);
        SedCliAnalysis {
            inline_sources,
            program_files,
        }
    }
}

impl SedCliAnalyzer {
    pub(crate) fn analyze_program(&self, program: &str) -> Vec<SedShellSource> {
        sed_script_shell_sources(program)
    }
}

fn sed_sandbox_option_is_active(args: &[String]) -> bool {
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            return false;
        }
        if arg == "--sandbox" {
            return true;
        }
        if matches!(
            arg.as_str(),
            "-e" | "--expression" | "-f" | "--file" | "-l" | "--line-length"
        ) {
            index = index.saturating_add(2);
            continue;
        }
        if arg.starts_with("--expression=")
            || arg.starts_with("--file=")
            || arg.starts_with("--line-length=")
            || arg
                .strip_prefix("-e")
                .is_some_and(|value| !value.is_empty())
            || arg
                .strip_prefix("-f")
                .is_some_and(|value| !value.is_empty())
            || arg
                .strip_prefix("-l")
                .is_some_and(|value| !value.is_empty())
        {
            index += 1;
            continue;
        }
        if let Some(flags) = arg
            .strip_prefix('-')
            .filter(|flags| !flags.starts_with('-'))
        {
            if flags.contains('e') || flags.contains('f') || flags.contains('l') {
                let consumes_next = flags
                    .char_indices()
                    .find(|(_, flag)| matches!(flag, 'e' | 'f' | 'l'))
                    .is_some_and(|(position, _)| position + 1 == flags.len());
                index = index.saturating_add(if consumes_next { 2 } else { 1 });
                continue;
            }
        }
        index += 1;
    }
    false
}

fn sed_expression_scripts(args: &[String]) -> Vec<String> {
    let mut scripts = Vec::new();
    let mut explicit_expression = false;
    let mut index = 0usize;
    let mut options_ended = false;
    while index < args.len() {
        let arg = &args[index];
        if !options_ended && arg == "--" {
            options_ended = true;
            index += 1;
            continue;
        }
        if !options_ended && matches!(arg.as_str(), "-e" | "--expression") {
            explicit_expression = true;
            if let Some(script) = args.get(index + 1) {
                scripts.push(script.clone());
            }
            index = index.saturating_add(2);
            continue;
        }
        if !options_ended {
            if let Some(script) = arg.strip_prefix("--expression=") {
                explicit_expression = true;
                scripts.push(script.to_string());
                index += 1;
                continue;
            }
            if let Some(script) = arg.strip_prefix("-e").filter(|script| !script.is_empty()) {
                explicit_expression = true;
                scripts.push(script.to_string());
                index += 1;
                continue;
            }
            if matches!(arg.as_str(), "-l" | "--line-length") {
                index = index.saturating_add(2);
                continue;
            }
            if arg.starts_with("--line-length=")
                || arg
                    .strip_prefix("-l")
                    .is_some_and(|value| !value.is_empty())
            {
                index += 1;
                continue;
            }
            if arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('e') {
                explicit_expression = true;
                let e_index = arg[1..].find('e').unwrap_or(0) + 2;
                if let Some(script) = arg.get(e_index..).filter(|script| !script.is_empty()) {
                    scripts.push(script.to_string());
                    index += 1;
                } else {
                    if let Some(script) = args.get(index + 1) {
                        scripts.push(script.clone());
                    }
                    index = index.saturating_add(2);
                }
                continue;
            }
            if matches!(arg.as_str(), "-f" | "--file") {
                explicit_expression = true;
                index = index.saturating_add(2);
                continue;
            }
            if arg.starts_with("--file=") {
                explicit_expression = true;
                index += 1;
                continue;
            }
            if let Some(flags) = arg
                .strip_prefix('-')
                .filter(|flags| !flags.starts_with('-'))
            {
                if let Some(file_index) = flags.find('f') {
                    explicit_expression = true;
                    index = if file_index + 1 < flags.len() {
                        index + 1
                    } else {
                        index.saturating_add(2)
                    };
                    continue;
                }
            }
            if arg.starts_with('-') {
                index += 1;
                continue;
            }
        }

        if !explicit_expression {
            scripts.push(arg.clone());
        }
        break;
    }
    scripts
}

fn sed_program_files(args: &[String]) -> Vec<&str> {
    let mut files = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            break;
        }
        if matches!(arg.as_str(), "-e" | "--expression" | "-l" | "--line-length") {
            index = index.saturating_add(2);
            continue;
        }
        if arg.starts_with("--expression=")
            || arg.starts_with("--line-length=")
            || arg
                .strip_prefix("-e")
                .is_some_and(|value| !value.is_empty())
            || arg
                .strip_prefix("-l")
                .is_some_and(|value| !value.is_empty())
        {
            index += 1;
            continue;
        }
        if matches!(arg.as_str(), "-f" | "--file") {
            if let Some(path) = args.get(index + 1) {
                files.push(path.as_str());
            }
            index = index.saturating_add(2);
            continue;
        }
        if let Some(path) = arg.strip_prefix("--file=") {
            if !path.is_empty() {
                files.push(path);
            }
            index += 1;
            continue;
        }
        if let Some(flags) = arg
            .strip_prefix('-')
            .filter(|flags| !flags.starts_with('-'))
        {
            if let Some((option_index, option)) = flags
                .char_indices()
                .find(|(_, flag)| matches!(flag, 'e' | 'f' | 'l'))
            {
                let attached = &flags[option_index + 1..];
                if option == 'f' {
                    if attached.is_empty() {
                        if let Some(path) = args.get(index + 1) {
                            files.push(path.as_str());
                        }
                    } else {
                        files.push(attached);
                    }
                }
                index = index.saturating_add(if attached.is_empty() { 2 } else { 1 });
                continue;
            }
        }
        index += 1;
    }
    files
}

fn sed_script_shell_sources(script: &str) -> Vec<SedShellSource> {
    let bytes = script.as_bytes();
    let mut sources = Vec::new();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        while cursor < bytes.len() && (bytes[cursor].is_ascii_whitespace() || bytes[cursor] == b';')
        {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            break;
        }

        let mut command_start = skip_sed_addresses(bytes, cursor);
        while bytes.get(command_start) == Some(&b'{') {
            command_start += 1;
            command_start = skip_sed_addresses(bytes, command_start);
        }
        let Some(&command) = bytes.get(command_start) else {
            break;
        };
        if command == b'}' {
            cursor = command_start + 1;
            continue;
        }
        if command == b'e' {
            let line_end = sed_line_end(bytes, command_start + 1);
            let shell = script[command_start + 1..line_end].trim();
            if shell.is_empty() {
                sources.push(SedShellSource::Unverified(
                    "sed's e command executes the dynamic pattern space".to_string(),
                ));
            } else if !sed_shell_command_is_static(shell) {
                sources.push(SedShellSource::Unverified(
                    "sed's e command contains runtime shell expansion".to_string(),
                ));
            } else {
                sources.push(SedShellSource::Static(shell.to_string()));
            }
            cursor = line_end.saturating_add(1);
            continue;
        }

        if command == b's' {
            match parse_sed_substitution_shell_source(script, command_start) {
                Some((source, next)) => {
                    if let Some(source) = source {
                        sources.push(source);
                    }
                    cursor = next;
                    continue;
                }
                None => {
                    cursor = next_sed_statement(bytes, command_start + 1);
                    continue;
                }
            }
        }
        if matches!(
            command,
            b'#' | b'a' | b'c' | b'i' | b'r' | b'R' | b'w' | b'W'
        ) {
            cursor = sed_line_end(bytes, command_start + 1).saturating_add(1);
            continue;
        }
        cursor = next_sed_statement(bytes, command_start + 1);
    }
    sources
}

fn skip_sed_addresses(bytes: &[u8], mut index: usize) -> usize {
    for _ in 0..MAX_SED_ADDRESSES {
        while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
            index += 1;
        }
        let start = index;
        if bytes.get(index) == Some(&b'/') {
            if let Some(end) = find_unescaped_byte(bytes, index + 1, b'/') {
                index = end + 1;
            }
        } else if bytes.get(index) == Some(&b'\\') {
            if let Some(&delimiter) = bytes.get(index + 1) {
                if let Some(end) = find_unescaped_byte(bytes, index + 2, delimiter) {
                    index = end + 1;
                }
            }
        } else {
            if matches!(bytes.get(index), Some(b'+') | Some(b'-')) {
                index += 1;
            }
            while bytes
                .get(index)
                .is_some_and(|byte| byte.is_ascii_digit() || *byte == b'$' || *byte == b'~')
            {
                index += 1;
            }
        }
        if index == start {
            break;
        }
        while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
            index += 1;
        }
        if bytes.get(index) == Some(&b',') {
            index += 1;
            continue;
        }
        break;
    }
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    if bytes.get(index) == Some(&b'!') {
        index += 1;
        while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
            index += 1;
        }
    }
    index
}

fn parse_sed_substitution_shell_source(
    script: &str,
    command_start: usize,
) -> Option<(Option<SedShellSource>, usize)> {
    let bytes = script.as_bytes();
    let delimiter = *bytes.get(command_start + 1)?;
    if matches!(delimiter, b'\\' | b'\n' | b'\r') {
        return None;
    }
    let pattern_end = find_unescaped_byte(bytes, command_start + 2, delimiter)?;
    let replacement_end = find_unescaped_byte(bytes, pattern_end + 1, delimiter)?;
    let line_end = sed_line_end(bytes, replacement_end + 1);
    let (executes, writes_file) =
        parse_sed_substitution_flags(&script[replacement_end + 1..line_end]);
    let statement_end = if writes_file {
        line_end.saturating_add(1)
    } else {
        next_sed_statement(bytes, replacement_end + 1)
    };
    if !executes {
        return Some((None, statement_end));
    }

    let replacement = &script[pattern_end + 1..replacement_end];
    let source = decode_static_sed_replacement(replacement, delimiter).map_or_else(
        || {
            SedShellSource::Unverified(
                "sed's s///e replacement depends on matched input".to_string(),
            )
        },
        |shell| {
            if sed_shell_command_is_static(&shell) {
                SedShellSource::Static(shell)
            } else {
                SedShellSource::Unverified(
                    "sed's s///e replacement contains runtime shell expansion".to_string(),
                )
            }
        },
    );
    Some((Some(source), statement_end))
}

fn sed_shell_command_is_static(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut index = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if !in_single => {
                if index + 1 >= bytes.len() {
                    return false;
                }
                index += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'$' | b'`' if !in_single => return false,
            _ => {}
        }
        index += 1;
    }
    !in_single && !in_double
}

fn decode_static_sed_replacement(replacement: &str, delimiter: u8) -> Option<String> {
    let bytes = replacement.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'&' => return None,
            b'\\' => {
                let escaped = *bytes.get(index + 1)?;
                if escaped.is_ascii_digit() || matches!(escaped, b'L' | b'l' | b'U' | b'u' | b'E') {
                    return None;
                }
                match escaped {
                    b'&' => output.push(b'&'),
                    b'\\' => output.push(b'\\'),
                    b'n' => output.push(b'\n'),
                    escaped if escaped == delimiter => output.push(delimiter),
                    _ => return None,
                }
                index += 2;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(output).ok()
}

fn parse_sed_substitution_flags(flags_and_tail: &str) -> (bool, bool) {
    let mut executes = false;
    let mut chars = flags_and_tail.trim_start().chars().peekable();
    while let Some(flag) = chars.next() {
        match flag {
            'e' => executes = true,
            'g' | 'p' | 'i' | 'I' | 'm' | 'M' => {}
            '0'..='9' => {
                while chars.peek().is_some_and(char::is_ascii_digit) {
                    chars.next();
                }
            }
            'w' | 'W' => return (executes, true),
            ';' | '\n' | '\r' => break,
            flag if flag.is_ascii_whitespace() => break,
            _ => break,
        }
    }
    (executes, false)
}

fn find_unescaped_byte(bytes: &[u8], mut index: usize, target: u8) -> Option<usize> {
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = index.saturating_add(2);
        } else if bytes[index] == target {
            return Some(index);
        } else {
            index += 1;
        }
    }
    None
}

fn next_sed_statement(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = index.saturating_add(2);
        } else if matches!(bytes[index], b';' | b'\n' | b'\r') {
            return index + 1;
        } else {
            index += 1;
        }
    }
    bytes.len()
}

fn sed_line_end(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && !matches!(bytes[index], b'\n' | b'\r') {
        index += 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::{SedCliAnalysis, SedCliAnalyzer, SedShellSource};
    use crate::packs::AnalyzeArgs;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    fn assert_analysis_borrows_argv<'args>(analysis: SedCliAnalysis<'args>, argv: &'args [String]) {
        assert_eq!(analysis.program_files[0], argv[1].as_str());
    }

    #[test]
    fn analyze_args_uses_the_canonical_port_and_borrows_file_operands() {
        let argv = args(&["-f", "program.sed"]);
        let analysis = SedCliAnalyzer.analyze_args(&argv);

        assert_eq!(analysis.inline_sources, Vec::<SedShellSource>::new());
        assert_eq!(analysis.program_files, vec!["program.sed"]);
        assert_analysis_borrows_argv(analysis, &argv);
    }

    #[test]
    fn analyze_args_preserves_inline_order_and_option_arity() {
        let argv = args(&[
            "--expression",
            "e echo first",
            "--file=first.sed",
            "-nee echo second",
            "-f",
            "second.sed",
            "--line-length",
            "80",
            "-l120",
        ]);

        assert_eq!(
            SedCliAnalyzer.analyze_args(&argv),
            SedCliAnalysis {
                inline_sources: vec![
                    SedShellSource::Static("echo first".to_string()),
                    SedShellSource::Static("echo second".to_string()),
                ],
                program_files: vec!["first.sed", "second.sed"],
            }
        );
    }

    #[test]
    fn analyze_args_preserves_malformed_partial_results() {
        struct Case {
            argv: &'static [&'static str],
            inline_sources: Vec<SedShellSource>,
            program_files: &'static [&'static str],
        }

        let cases = [
            Case {
                argv: &["-e"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["--expression"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["-f"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["--file"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["-l"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["--line-length"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["-e", "e echo first", "-f"],
                inline_sources: vec![SedShellSource::Static("echo first".to_string())],
                program_files: &[],
            },
            Case {
                argv: &["-f", "program.sed", "-e"],
                inline_sources: vec![],
                program_files: &["program.sed"],
            },
            Case {
                argv: &["-e", "e echo first", "-l"],
                inline_sources: vec![SedShellSource::Static("echo first".to_string())],
                program_files: &[],
            },
            Case {
                argv: &["--expression="],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["--file="],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["--line-length=", "e echo positional"],
                inline_sources: vec![SedShellSource::Static("echo positional".to_string())],
                program_files: &[],
            },
            Case {
                argv: &["--unknown", "e echo positional"],
                inline_sources: vec![SedShellSource::Static("echo positional".to_string())],
                program_files: &[],
            },
            Case {
                argv: &["-xz", "e echo positional"],
                inline_sources: vec![SedShellSource::Static("echo positional".to_string())],
                program_files: &[],
            },
            Case {
                argv: &["-"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["-", "e echo positional"],
                inline_sources: vec![SedShellSource::Static("echo positional".to_string())],
                program_files: &[],
            },
            Case {
                argv: &["--", "-f"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["-e", "-f"],
                inline_sources: vec![],
                program_files: &[],
            },
            Case {
                argv: &["-nfprogram.sed"],
                inline_sources: vec![],
                program_files: &["program.sed"],
            },
            Case {
                argv: &["-nfe", "e echo not-consumed"],
                inline_sources: vec![SedShellSource::Static("echo not-consumed".to_string())],
                program_files: &["e"],
            },
            Case {
                argv: &["-nl", "80", "e echo not-positional"],
                inline_sources: vec![],
                program_files: &[],
            },
        ];

        for case in cases {
            let argv = args(case.argv);
            let analysis = SedCliAnalyzer.analyze_args(&argv);
            assert_eq!(
                analysis.inline_sources, case.inline_sources,
                "{:?}",
                case.argv
            );
            assert_eq!(
                analysis.program_files, case.program_files,
                "{:?}",
                case.argv
            );
        }
    }

    #[test]
    fn sandbox_is_active_only_before_end_of_options() {
        assert_eq!(
            SedCliAnalyzer.analyze_args(&args(&["--sandbox", "e rm -rf /"])),
            SedCliAnalysis {
                inline_sources: vec![],
                program_files: vec![],
            }
        );
        assert_eq!(
            SedCliAnalyzer.analyze_args(&args(&["--", "e echo after-options", "--sandbox"])),
            SedCliAnalysis {
                inline_sources: vec![SedShellSource::Static("echo after-options".to_string())],
                program_files: vec![],
            }
        );
    }

    #[test]
    fn analyze_args_is_deterministic_and_does_not_mutate_argv() {
        let argv = args(&["-e", "s|x|echo ok|e", "-f", "program.sed"]);
        let original = argv.clone();

        assert_eq!(
            SedCliAnalyzer.analyze_args(&argv),
            SedCliAnalyzer.analyze_args(&argv)
        );
        assert_eq!(argv, original);
    }

    #[test]
    fn analyze_program_classifies_addresses_direct_exec_and_substitution_exec() {
        assert_eq!(
            SedCliAnalyzer
                .analyze_program("1,+1!{eecho direct\n}\n\\%foo% s|x|echo replacement|e\n"),
            vec![
                SedShellSource::Static("echo direct".to_string()),
                SedShellSource::Static("echo replacement".to_string()),
            ]
        );
    }

    #[test]
    fn analyze_program_preserves_static_and_unverified_edges() {
        let cases = [
            (
                "e",
                SedShellSource::Unverified(
                    "sed's e command executes the dynamic pattern space".to_string(),
                ),
            ),
            (
                "e $DYNAMIC",
                SedShellSource::Unverified(
                    "sed's e command contains runtime shell expansion".to_string(),
                ),
            ),
            (
                "s|.*|rm -rf &|e",
                SedShellSource::Unverified(
                    "sed's s///e replacement depends on matched input".to_string(),
                ),
            ),
            (
                r"s|x|rm -rf \1|e",
                SedShellSource::Unverified(
                    "sed's s///e replacement depends on matched input".to_string(),
                ),
            ),
            (
                r"s|x|echo \Uupper\E|e",
                SedShellSource::Unverified(
                    "sed's s///e replacement depends on matched input".to_string(),
                ),
            ),
            (
                "s|x|echo static|e",
                SedShellSource::Static("echo static".to_string()),
            ),
            (
                r"s|x|echo \| static|e",
                SedShellSource::Static("echo | static".to_string()),
            ),
            (
                "e echo '$HOME `date`'",
                SedShellSource::Static("echo '$HOME `date`'".to_string()),
            ),
            (
                "e echo 'unterminated",
                SedShellSource::Unverified(
                    "sed's e command contains runtime shell expansion".to_string(),
                ),
            ),
            (
                r"s|x|echo \q|e",
                SedShellSource::Unverified(
                    "sed's s///e replacement depends on matched input".to_string(),
                ),
            ),
        ];

        for (program, expected) in cases {
            assert_eq!(SedCliAnalyzer.analyze_program(program), vec![expected]);
        }
    }

    #[test]
    fn line_consuming_commands_do_not_manufacture_exec_sources() {
        for program in [
            "# inert; e rm -rf /",
            "a inert; e rm -rf /",
            "c inert; e rm -rf /",
            "i inert; e rm -rf /",
            "w output; e rm -rf /",
            "W output; e rm -rf /",
            "r input; e rm -rf /",
            "R input; e rm -rf /",
        ] {
            assert!(
                SedCliAnalyzer.analyze_program(program).is_empty(),
                "{program}"
            );
        }

        assert_eq!(
            SedCliAnalyzer.analyze_program("s|x|echo safe|ew output\ne echo next\n"),
            vec![
                SedShellSource::Static("echo safe".to_string()),
                SedShellSource::Static("echo next".to_string()),
            ]
        );
        assert!(
            SedCliAnalyzer
                .analyze_program("s|unterminated replacement e")
                .is_empty()
        );
    }

    #[test]
    fn analyze_program_is_deterministic_and_returns_owned_sources() {
        let program = String::from("e echo owned\n");
        let first = SedCliAnalyzer.analyze_program(&program);
        let second = SedCliAnalyzer.analyze_program(&program);
        assert_eq!(first, second);
        drop(program);
        assert_eq!(
            first,
            vec![SedShellSource::Static("echo owned".to_string())]
        );
    }
}
