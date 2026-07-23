//! Static analysis for POSIX inline launchers and executable shell sources.

use crate::normalize::{
    NormalizeTokenKind, ShellDialect, ShellTokenDecoder, ShellTokenRole, strip_wrapper_prefixes,
    tokenize_for_shell_dialect,
};
use crate::packs::{AnalyzeArgs, split_command_segments_in_dialect};
use ast_grep_core::{AstGrep, Doc};
use ast_grep_language::SupportLang;
use std::borrow::Cow;
use std::ops::Range;
use std::path::PathBuf;

/// Analyzer operation that produced a POSIX shell-source diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnalyzerOrigin {
    /// Obfuscated inline interpreter discovery or payload classification.
    CoreInlineLauncher,
    /// `eval`, pipeline-shell, or other executable-source classification.
    CoreExecutableSource,
}

/// One verified nested POSIX source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NestedShellSource<'src> {
    /// Executable source, owned whenever decoding or reconstruction changed it.
    pub source: Cow<'src, str>,
    /// Proven dialect of the nested source.
    pub dialect: ShellDialect,
    /// Stable legacy context for evaluator result decoration.
    pub context: Cow<'src, str>,
    /// Whether the nested command inherits automated standard input.
    pub automated_stdin: bool,
    /// Half-open origin range in the current analyzer input.
    pub origin: Range<usize>,
    /// Zero-based range covering the nested source's coordinate root.
    pub nested_source_origin: Range<usize>,
}

/// Fail-closed fact for a recognized but unverifiable POSIX source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShellSourceDiagnostic<'src> {
    /// Analyzer operation that emitted this diagnostic.
    pub origin: AnalyzerOrigin,
    /// Exact legacy reason text.
    pub reason: Cow<'src, str>,
    /// Half-open origin range in the current analyzer input when available.
    pub source_span: Option<Range<usize>>,
}

/// One ordered source-analysis fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CoreShellFact<'src> {
    /// Statically reconstructed executable source.
    Source(NestedShellSource<'src>),
    /// Applicable source whose semantics cannot be proven statically.
    Unverified(ShellSourceDiagnostic<'src>),
}

/// Result of one core shell-source analyzer operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CoreShellAnalysis<'src> {
    /// The operation found no applicable shell-source surface.
    NotApplicable,
    /// Ordered source and diagnostic facts.
    Facts(Vec<CoreShellFact<'src>>),
}

/// Zero-sized classifier for arguments following a POSIX shell executable.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PosixShellHostAnalyzer;

/// Classification of argv following a POSIX shell executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PosixHostArgsAnalysis<'args> {
    /// `-c`/`--command` selects an inline source and leaves positional arguments.
    Inline {
        payload: &'args str,
        arguments: &'args [String],
    },
    /// The shell consumes standard input as executable source.
    ReadsStdin,
    /// A positional script operand supplies executable source outside this analyzer.
    ScriptOperand { path: &'args str },
    /// Help/version options exit without consuming executable source.
    ExitOnly,
    /// Applicable argv whose option arity or source mode cannot be proven.
    ApplicableButUnverified(Cow<'args, str>),
}

impl AnalyzeArgs for PosixShellHostAnalyzer {
    type Analysis<'args> = PosixHostArgsAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        let mut index = 0usize;
        let mut force_stdin = false;
        while let Some(argument) = args.get(index) {
            if argument == "--" {
                return args
                    .get(index + 1)
                    .map_or(PosixHostArgsAnalysis::ReadsStdin, |path| {
                        PosixHostArgsAnalysis::ScriptOperand { path }
                    });
            }
            if argument == "-" {
                return PosixHostArgsAnalysis::ReadsStdin;
            }
            if matches!(argument.as_str(), "--help" | "--version") {
                return PosixHostArgsAnalysis::ExitOnly;
            }
            if matches!(
                argument.as_str(),
                "-o" | "+o" | "-O" | "+O" | "--init-file" | "--rcfile"
            ) {
                if args.get(index + 1).is_none() {
                    return PosixHostArgsAnalysis::ApplicableButUnverified(Cow::Owned(format!(
                        "POSIX shell option {argument:?} is missing its value"
                    )));
                }
                index += 2;
                continue;
            }
            if argument.starts_with("--init-file=") || argument.starts_with("--rcfile=") {
                index += 1;
                continue;
            }
            if argument == "--command" {
                let Some(payload) = args.get(index + 1) else {
                    return PosixHostArgsAnalysis::ApplicableButUnverified(Cow::Borrowed(
                        "POSIX shell inline command option has no payload",
                    ));
                };
                return PosixHostArgsAnalysis::Inline {
                    payload,
                    arguments: &args[index + 2..],
                };
            }
            if let Some(flags) = argument
                .strip_prefix('-')
                .filter(|flags| !flags.is_empty() && !flags.starts_with('-'))
            {
                if flags.contains('c') {
                    let Some(payload) = args.get(index + 1) else {
                        return PosixHostArgsAnalysis::ApplicableButUnverified(Cow::Borrowed(
                            "POSIX shell inline command option has no payload",
                        ));
                    };
                    return PosixHostArgsAnalysis::Inline {
                        payload,
                        arguments: &args[index + 2..],
                    };
                }
                force_stdin |= flags.contains('s');
                index += 1;
                continue;
            }
            return if force_stdin {
                PosixHostArgsAnalysis::ReadsStdin
            } else {
                PosixHostArgsAnalysis::ScriptOperand { path: argument }
            };
        }
        PosixHostArgsAnalysis::ReadsStdin
    }
}

/// Zero-sized raw-command analyzer for POSIX executable sources.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ShellSourceAnalyzer;

#[derive(Debug, Clone, PartialEq, Eq)]
enum InlineLauncherParse<'src> {
    NotLauncher,
    Source {
        source: Cow<'src, str>,
        context: Cow<'src, str>,
    },
    Unverified(Cow<'src, str>),
}

fn shell_word_value(raw: &str) -> Option<Cow<'_, str>> {
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    decoder.decode(raw, ShellTokenRole::Syntax)
}

fn posix_inline_shell_name(name: &str) -> bool {
    matches!(name, "bash" | "sh" | "zsh" | "fish" | "ksh" | "dash")
}

fn non_shell_inline_interpreter_name(name: &str) -> bool {
    [
        "python", "python3", "ruby", "irb", "perl", "node", "nodejs", "php", "lua",
    ]
    .iter()
    .any(|prefix| {
        name == *prefix
            || name.strip_prefix(prefix).is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'.')
            })
    })
}

fn decoded_posix_executable_name(raw: &str) -> Option<String> {
    let decoded = shell_word_value(raw)?;
    let basename = decoded.rsplit('/').next().unwrap_or(&decoded);
    (!basename.is_empty()).then(|| basename.to_ascii_lowercase())
}

fn posix_executable_word_is_plain(raw: &str) -> bool {
    !raw.bytes().any(|byte| {
        matches!(
            byte,
            b'\'' | b'"' | b'\\' | b'$' | b'`' | b'*' | b'?' | b'[' | b'{' | b'~'
        )
    })
}

fn contains_dynamic_posix_substitution(raw: &str) -> bool {
    raw.contains(crate::packs::core::git::POSIX_DYNAMIC_QUOTED)
        || raw.contains(crate::packs::core::git::POSIX_DYNAMIC_UNQUOTED)
}

fn posix_inline_flag_position(name: Option<&str>, words: &[&str]) -> Option<usize> {
    words.iter().enumerate().skip(1).find_map(|(index, raw)| {
        let flag = shell_word_value(raw)?;
        if !flag.starts_with('-') || flag == "-" {
            return None;
        }
        let lower = flag.to_ascii_lowercase();
        let is_inline = if let Some(name) = name {
            if posix_inline_shell_name(name) {
                lower == "--command"
                    || lower
                        .strip_prefix('-')
                        .is_some_and(|short| !short.starts_with('-') && short.contains('c'))
            } else if name.starts_with("python") {
                matches!(lower.as_str(), "-c" | "-e")
            } else if matches!(name, "ruby" | "irb" | "perl" | "lua")
                || name.starts_with("ruby")
                || name.starts_with("perl")
                || name.starts_with("lua")
            {
                matches!(flag.as_ref(), "-e" | "-E")
            } else if name.starts_with("node") {
                matches!(lower.as_str(), "-e" | "--eval" | "-p" | "--print")
            } else if name.starts_with("php") {
                lower == "-r"
            } else {
                false
            }
        } else {
            matches!(
                lower.as_str(),
                "-c" | "-e" | "-p" | "-r" | "--eval" | "--print" | "--command"
            ) || lower
                .strip_prefix('-')
                .is_some_and(|short| !short.starts_with('-') && short.contains('c'))
        };
        is_inline.then_some(index)
    })
}

fn validate_payload(source: String, max_payload_bytes: usize) -> Result<String, String> {
    let source = source.trim().to_string();
    if source.is_empty() {
        return Err("embedded launcher command is empty".to_string());
    }
    if source.len() > max_payload_bytes {
        return Err(format!(
            "embedded launcher command exceeds the {max_payload_bytes}-byte analysis limit"
        ));
    }
    Ok(source)
}

fn parse_inline_launcher_segment(
    segment: &str,
    max_payload_bytes: usize,
) -> InlineLauncherParse<'_> {
    let stripped = strip_wrapper_prefixes(segment);
    let original_segment = stripped.normalized.as_ref();
    let original_raw_executable = tokenize_for_shell_dialect(original_segment, ShellDialect::Posix)
        .into_iter()
        .find(|token| token.kind == NormalizeTokenKind::Word)
        .and_then(|token| token.text(original_segment));
    let substitution_view = crate::packs::core::git::posix_substitution_view(original_segment)
        .ok()
        .filter(|view| view.command != original_segment);
    let resolved_segment = substitution_view
        .as_ref()
        .map_or(original_segment, |view| view.command.as_str());
    let tokens = tokenize_for_shell_dialect(resolved_segment, ShellDialect::Posix);
    if tokens
        .iter()
        .any(|token| token.kind == NormalizeTokenKind::Separator)
    {
        return InlineLauncherParse::NotLauncher;
    }
    let words: Vec<&str> = tokens
        .iter()
        .filter(|token| token.kind == NormalizeTokenKind::Word)
        .filter_map(|token| token.text(resolved_segment))
        .collect();
    let Some(raw_executable) = words.first().copied() else {
        return InlineLauncherParse::NotLauncher;
    };
    let executable_was_statically_resolved = original_raw_executable
        .is_some_and(|original| original != raw_executable)
        && !contains_dynamic_posix_substitution(raw_executable);

    let decoded_name = decoded_posix_executable_name(raw_executable);
    let dynamic_executable = contains_dynamic_posix_substitution(raw_executable)
        || decoded_name.is_none()
        || decoded_name.as_ref().is_some_and(|name| {
            name.bytes()
                .any(|byte| matches!(byte, b'$' | b'`' | b'*' | b'?' | b'[' | b'{' | b'(' | b')'))
        });
    if dynamic_executable {
        return if posix_inline_flag_position(None, &words).is_some() {
            InlineLauncherParse::Unverified(Cow::Borrowed(
                "a dynamically assembled executable is followed by an inline-code flag",
            ))
        } else {
            InlineLauncherParse::NotLauncher
        };
    }

    let name = decoded_name.expect("dynamic executable returned above");
    let recognized = posix_inline_shell_name(&name) || non_shell_inline_interpreter_name(&name);
    if !recognized
        || (posix_executable_word_is_plain(raw_executable) && !executable_was_statically_resolved)
    {
        return InlineLauncherParse::NotLauncher;
    }
    let Some(flag_index) = posix_inline_flag_position(Some(&name), &words) else {
        return InlineLauncherParse::NotLauncher;
    };
    if words
        .get(flag_index)
        .is_some_and(|raw_flag| contains_dynamic_posix_substitution(raw_flag))
    {
        return InlineLauncherParse::Unverified(Cow::Owned(format!(
            "obfuscated inline {name} flag cannot be statically decoded"
        )));
    }
    if !posix_inline_shell_name(&name) {
        return InlineLauncherParse::Unverified(Cow::Owned(format!(
            "obfuscated inline {name} source requires language-aware extraction"
        )));
    }
    let Some(raw_payload) = words.get(flag_index + 1) else {
        return InlineLauncherParse::Unverified(Cow::Owned(format!(
            "obfuscated inline {name} launcher has no payload"
        )));
    };
    if contains_dynamic_posix_substitution(raw_payload) {
        return InlineLauncherParse::Unverified(Cow::Owned(format!(
            "obfuscated inline {name} payload contains a dynamic command substitution"
        )));
    }
    let Some(payload) = shell_word_value(raw_payload) else {
        return InlineLauncherParse::Unverified(Cow::Owned(format!(
            "obfuscated inline {name} payload cannot be statically decoded"
        )));
    };
    match validate_payload(payload.into_owned(), max_payload_bytes) {
        Ok(source) => InlineLauncherParse::Source {
            source: Cow::Owned(source),
            context: Cow::Owned(format!("obfuscated {name} inline launcher")),
        },
        Err(reason) => InlineLauncherParse::Unverified(Cow::Owned(reason)),
    }
}

fn segment_origin(command: &str, segment: &str) -> Range<usize> {
    let command_start = command.as_ptr() as usize;
    let segment_start = segment.as_ptr() as usize;
    let start = segment_start
        .checked_sub(command_start)
        .filter(|start| start.saturating_add(segment.len()) <= command.len())
        .unwrap_or_else(|| command.find(segment).unwrap_or(0));
    start..start + segment.len()
}

impl ShellSourceAnalyzer {
    /// Analyze obfuscated POSIX inline launchers without recursive evaluation.
    #[must_use]
    pub(crate) fn analyze_inline_launchers<'src>(
        &self,
        command: &'src str,
        outer_dialect: ShellDialect,
        max_payload_bytes: usize,
        inherited_automated_stdin: bool,
    ) -> CoreShellAnalysis<'src> {
        if !matches!(outer_dialect, ShellDialect::Posix | ShellDialect::Unknown) {
            return CoreShellAnalysis::NotApplicable;
        }
        let mut facts = Vec::new();
        for segment in split_command_segments_in_dialect(command, ShellDialect::Posix) {
            let origin = segment_origin(command, segment);
            match parse_inline_launcher_segment(segment, max_payload_bytes) {
                InlineLauncherParse::NotLauncher => {}
                InlineLauncherParse::Source { source, context } => {
                    let nested_source_origin = 0..source.len();
                    let automated_stdin = inherited_automated_stdin
                        || crate::packs::core::filesystem::rm_segment_receives_automated_stdin(
                            command,
                            origin.start,
                            outer_dialect,
                        );
                    facts.push(CoreShellFact::Source(NestedShellSource {
                        source,
                        dialect: ShellDialect::Posix,
                        context,
                        automated_stdin,
                        origin,
                        nested_source_origin,
                    }));
                }
                InlineLauncherParse::Unverified(reason) => {
                    facts.push(CoreShellFact::Unverified(ShellSourceDiagnostic {
                        origin: AnalyzerOrigin::CoreInlineLauncher,
                        reason,
                        source_span: Some(origin),
                    }));
                }
            }
        }
        if facts.is_empty() {
            CoreShellAnalysis::NotApplicable
        } else {
            CoreShellAnalysis::Facts(facts)
        }
    }

    /// Collect static `eval` and POSIX pipeline-shell sources without recursion.
    #[must_use]
    pub(crate) fn collect_executable_sources<'src>(
        &self,
        command: &'src str,
        outer_dialect: ShellDialect,
        max_payload_bytes: usize,
        inherited_automated_stdin: bool,
    ) -> CoreShellAnalysis<'src> {
        if !matches!(outer_dialect, ShellDialect::Posix | ShellDialect::Unknown) {
            return CoreShellAnalysis::NotApplicable;
        }

        let mut facts = Vec::new();
        collect_posix_eval_sources(
            command,
            max_payload_bytes,
            inherited_automated_stdin,
            &mut facts,
        );
        collect_posix_pipeline_shell_sources(
            command,
            max_payload_bytes,
            inherited_automated_stdin,
            &mut facts,
        );
        if facts.is_empty() {
            CoreShellAnalysis::NotApplicable
        } else {
            CoreShellAnalysis::Facts(facts)
        }
    }
}

const MAX_EXECUTABLE_TEXT_SOURCES: usize = 32;
const MAX_STATIC_SHELL_SOURCE_TERMS: usize = 128;

fn source_fact<'src>(
    source: String,
    context: &'static str,
    automated_stdin: bool,
    origin: Range<usize>,
    max_payload_bytes: usize,
) -> CoreShellFact<'src> {
    if source.len() > max_payload_bytes {
        return diagnostic_fact(
            "executable text source exceeds dcg's bounded static-analysis limit",
            origin,
        );
    }
    let nested_source_origin = 0..source.len();
    CoreShellFact::Source(NestedShellSource {
        source: Cow::Owned(source),
        dialect: ShellDialect::Posix,
        context: Cow::Borrowed(context),
        automated_stdin,
        origin,
        nested_source_origin,
    })
}

fn diagnostic_fact<'src>(reason: &'static str, origin: Range<usize>) -> CoreShellFact<'src> {
    CoreShellFact::Unverified(ShellSourceDiagnostic {
        origin: AnalyzerOrigin::CoreExecutableSource,
        reason: Cow::Borrowed(reason),
        source_span: Some(origin),
    })
}

fn push_bounded_fact<'src>(facts: &mut Vec<CoreShellFact<'src>>, fact: CoreShellFact<'src>) {
    if facts.len() < MAX_EXECUTABLE_TEXT_SOURCES {
        if !facts.contains(&fact) {
            facts.push(fact);
        }
        return;
    }
    if !facts.iter().any(|fact| {
        matches!(
            fact,
            CoreShellFact::Unverified(diagnostic)
                if diagnostic.reason
                    == "command contains too many executable text sinks for bounded analysis"
        )
    }) {
        facts.push(diagnostic_fact(
            "command contains too many executable text sinks for bounded analysis",
            0..0,
        ));
    }
}

fn posix_eval_word_has_dynamic_source(raw: &str) -> bool {
    let mut chars = raw.chars().peekable();
    let mut single = false;
    let mut double = false;
    while let Some(character) = chars.next() {
        match character {
            '\\' if !single => {
                chars.next();
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if !single && chars.peek() == Some(&'\'') => {
                chars.next();
                single = true;
            }
            '$' if !single && chars.peek() == Some(&'"') => {
                chars.next();
                double = true;
            }
            '$' | '`' if !single => return true,
            '*' | '?' | '[' | '{' | '~' if !single && !double => return true,
            '<' | '>' if !single && chars.peek() == Some(&'(') => return true,
            _ => {}
        }
    }
    single || double
}

fn static_posix_eval_source(argument_text: &str, max_payload_bytes: usize) -> Result<String, ()> {
    if argument_text.len() > max_payload_bytes {
        return Err(());
    }
    let tokens = tokenize_for_shell_dialect(argument_text, ShellDialect::Posix);
    if tokens
        .iter()
        .any(|token| token.kind == NormalizeTokenKind::Separator)
    {
        return Err(());
    }
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    let mut words = Vec::new();
    for token in tokens
        .iter()
        .filter(|token| token.kind == NormalizeTokenKind::Word)
    {
        if words.len() >= MAX_STATIC_SHELL_SOURCE_TERMS {
            return Err(());
        }
        let raw = token.text(argument_text).ok_or(())?;
        if posix_eval_word_has_dynamic_source(raw) {
            return Err(());
        }
        words.push(
            decoder
                .decode(raw, ShellTokenRole::Syntax)
                .ok_or(())?
                .into_owned(),
        );
    }
    Ok(words.join(" "))
}

fn collect_posix_eval_sources<'src>(
    command: &'src str,
    max_payload_bytes: usize,
    inherited_automated_stdin: bool,
    facts: &mut Vec<CoreShellFact<'src>>,
) {
    for segment in split_command_segments_in_dialect(command, ShellDialect::Posix) {
        let tokens = tokenize_for_shell_dialect(segment, ShellDialect::Posix);
        let words: Vec<_> = tokens
            .iter()
            .filter(|token| token.kind == NormalizeTokenKind::Word)
            .collect();
        let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
        let mut index = 0usize;
        while let Some(token) = words.get(index) {
            let Some(raw) = token.text(segment) else {
                break;
            };
            let Some(decoded) = decoder.decode(raw, ShellTokenRole::Syntax) else {
                index += 1;
                continue;
            };
            if crate::normalize::is_env_assignment(decoded.as_ref()) {
                index += 1;
                continue;
            }
            if matches!(decoded.as_ref(), "command" | "builtin") {
                index += 1;
            }
            break;
        }
        let Some(token) = words.get(index) else {
            continue;
        };
        let Some(raw_command) = token.text(segment) else {
            continue;
        };
        let mut command_decoder = ShellTokenDecoder::new(ShellDialect::Posix);
        if command_decoder
            .decode(raw_command, ShellTokenRole::Syntax)
            .is_none_or(|decoded| decoded != "eval")
        {
            continue;
        }
        let origin = segment_origin(command, segment);
        let arguments = segment
            .get(token.byte_range.end..)
            .map(str::trim)
            .unwrap_or_default();
        let fact = match static_posix_eval_source(arguments, max_payload_bytes) {
            Ok(source) => source_fact(
                source,
                "POSIX eval executes an embedded shell command",
                inherited_automated_stdin,
                origin,
                max_payload_bytes,
            ),
            Err(()) if arguments.len() > max_payload_bytes => diagnostic_fact(
                "executable text source exceeds dcg's bounded static-analysis limit",
                origin,
            ),
            Err(()) => diagnostic_fact(
                "POSIX eval receives source that dcg cannot statically verify",
                origin,
            ),
        };
        push_bounded_fact(facts, fact);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProducerSource {
    Static(String),
    File(PathBuf),
    Unverified,
}

fn command_tokens(command: &str) -> Option<(String, Vec<String>)> {
    let stripped = strip_wrapper_prefixes(command);
    let mut tokens = shell_words::split(stripped.normalized.as_ref()).ok()?;
    while tokens.first().is_some_and(|token| {
        crate::normalize::is_env_assignment(token) || matches!(token.as_str(), "command" | "exec")
    }) {
        tokens.remove(0);
    }
    let executable = tokens.first()?.rsplit('/').next()?.to_ascii_lowercase();
    tokens.remove(0);
    Some((executable, tokens))
}

fn contains_dynamic_shell_output(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut index = 0usize;
    let mut single = false;
    let mut double = false;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if !single && index + 1 < bytes.len() => index += 2,
            b'\'' if !double => {
                single = !single;
                index += 1;
            }
            b'"' if !single => {
                double = !double;
                index += 1;
            }
            byte if !single
                && (matches!(byte, b'$' | b'`')
                    || !double && matches!(byte, b'*' | b'?' | b'[' | b'{' | b'~')) =>
            {
                return true;
            }
            _ => index += 1,
        }
    }
    single || double
}

fn decode_backslash_escapes(value: &str) -> Option<String> {
    let chars: Vec<char> = value.chars().collect();
    let mut output = String::with_capacity(value.len());
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] != '\\' {
            output.push(chars[index]);
            index += 1;
            continue;
        }
        index += 1;
        let escaped = *chars.get(index)?;
        match escaped {
            'a' => output.push('\x07'),
            'b' => output.push('\x08'),
            'c' => break,
            'e' | 'E' => output.push('\x1b'),
            'f' => output.push('\x0c'),
            'n' => output.push('\n'),
            'r' => output.push('\r'),
            't' => output.push('\t'),
            'v' => output.push('\x0b'),
            '\\' => output.push('\\'),
            other => output.push(other),
        }
        index += 1;
    }
    Some(output)
}

fn render_literal_printf(args: &[String]) -> Option<String> {
    let format = decode_backslash_escapes(args.first()?)?;
    let values = &args[1..];
    let mut output = String::new();
    let mut value_index = 0usize;
    loop {
        let pass_start = value_index;
        let mut chars = format.chars().peekable();
        while let Some(character) = chars.next() {
            if character != '%' {
                output.push(character);
                continue;
            }
            if chars.peek() == Some(&'%') {
                chars.next();
                output.push('%');
                continue;
            }
            while chars.peek().is_some_and(|next| {
                matches!(next, '-' | '+' | ' ' | '#' | '0') || next.is_ascii_digit() || *next == '.'
            }) {
                chars.next();
            }
            let conversion = chars.next()?;
            let value = values.get(value_index).map_or("", String::as_str);
            value_index = value_index.saturating_add(1);
            match conversion {
                's' => output.push_str(value),
                'b' => output.push_str(&decode_backslash_escapes(value)?),
                'c' => output.push(value.chars().next().unwrap_or('\0')),
                _ => return None,
            }
        }
        if value_index >= values.len() || value_index == pass_start {
            break;
        }
    }
    Some(output)
}

fn static_producer_source(command: &str) -> ProducerSource {
    if contains_dynamic_shell_output(command) {
        return ProducerSource::Unverified;
    }
    if split_command_segments_in_dialect(command, ShellDialect::Posix).len() != 1 {
        return ProducerSource::Unverified;
    }
    let Some((executable, mut args)) = command_tokens(command) else {
        return ProducerSource::Unverified;
    };
    match executable.as_str() {
        "echo" => {
            let mut decode_escapes = false;
            while let Some(option) = args.first() {
                let Some(flags) = option.strip_prefix('-') else {
                    break;
                };
                if flags.is_empty() || !flags.chars().all(|flag| matches!(flag, 'n' | 'e' | 'E')) {
                    break;
                }
                for flag in flags.chars() {
                    if flag == 'e' {
                        decode_escapes = true;
                    } else if flag == 'E' {
                        decode_escapes = false;
                    }
                }
                args.remove(0);
            }
            let output = args.join(" ");
            if decode_escapes {
                decode_backslash_escapes(&output)
                    .map_or(ProducerSource::Unverified, ProducerSource::Static)
            } else {
                ProducerSource::Static(output)
            }
        }
        "printf" => {
            render_literal_printf(&args).map_or(ProducerSource::Unverified, ProducerSource::Static)
        }
        "cat" => {
            let files: Vec<_> = args.iter().filter(|arg| !arg.starts_with('-')).collect();
            if files.len() == 1 {
                ProducerSource::File(PathBuf::from(files[0]))
            } else {
                ProducerSource::Unverified
            }
        }
        _ => ProducerSource::Unverified,
    }
}

fn is_literal_pipeline_passthrough(command: &str) -> bool {
    command_tokens(command).is_some_and(|(executable, args)| executable == "cat" && args.is_empty())
}

fn has_explicit_stdin_redirect(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut index = 0usize;
    let mut single = false;
    let mut double = false;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if !single && index + 1 < bytes.len() => index += 2,
            b'\'' if !double => {
                single = !single;
                index += 1;
            }
            b'"' if !single => {
                double = !double;
                index += 1;
            }
            b'<' if !single && !double => {
                let mut descriptor_start = index;
                while descriptor_start > 0 && bytes[descriptor_start - 1].is_ascii_digit() {
                    descriptor_start -= 1;
                }
                if descriptor_start < index {
                    let has_descriptor_boundary = descriptor_start == 0
                        || bytes[descriptor_start - 1].is_ascii_whitespace()
                        || matches!(bytes[descriptor_start - 1], b';' | b'&' | b'|');
                    if has_descriptor_boundary && &command[descriptor_start..index] != "0" {
                        index += 1;
                        continue;
                    }
                }
                return true;
            }
            _ => index += 1,
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipelineShellInputMode {
    ReadsStdin,
    DoesNotReadStdin,
    Unverified,
}

fn shell_input_mode(command: &str) -> Option<PipelineShellInputMode> {
    let (executable, args) = command_tokens(command)?;
    if !posix_inline_shell_name(&executable) {
        return None;
    }
    let analysis = PosixShellHostAnalyzer.analyze_args(&args);
    Some(match analysis {
        PosixHostArgsAnalysis::ReadsStdin => PipelineShellInputMode::ReadsStdin,
        PosixHostArgsAnalysis::ApplicableButUnverified(_) => PipelineShellInputMode::Unverified,
        PosixHostArgsAnalysis::Inline { .. }
        | PosixHostArgsAnalysis::ScriptOperand { .. }
        | PosixHostArgsAnalysis::ExitOnly => PipelineShellInputMode::DoesNotReadStdin,
    })
}

fn ast_contains_error<D: Doc>(root: ast_grep_core::Node<'_, D>) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.kind().as_ref() == "ERROR" {
            return true;
        }
        pending.extend(node.children());
    }
    false
}

fn collect_posix_pipeline_shell_sources<'src>(
    command: &'src str,
    max_payload_bytes: usize,
    inherited_automated_stdin: bool,
    facts: &mut Vec<CoreShellFact<'src>>,
) {
    if !command.as_bytes().contains(&b'|') {
        return;
    }
    let ast = AstGrep::new(command, SupportLang::Bash);
    if ast_contains_error(ast.root()) {
        return;
    }
    let mut pending = vec![ast.root()];
    while let Some(node) = pending.pop() {
        if node.kind().as_ref() == "pipeline" {
            let mut pipeline_range = node.range();
            if let Some(parent) = node.parent() {
                let parent_wraps_pipeline = parent.kind().as_ref() == "redirected_statement"
                    && parent
                        .field("body")
                        .is_some_and(|body| body.range() == pipeline_range);
                if parent_wraps_pipeline && has_explicit_stdin_redirect(parent.text().as_ref()) {
                    pipeline_range.end = parent.range().end;
                }
            }
            let separators: Vec<_> = node
                .children()
                .filter(|child| matches!(child.kind().as_ref(), "|" | "|&"))
                .map(|child| child.range())
                .collect();
            let mut stage_start = pipeline_range.start;
            let mut stage_ranges = Vec::with_capacity(separators.len() + 1);
            for separator in separators {
                stage_ranges.push(stage_start..separator.start);
                stage_start = separator.end;
            }
            stage_ranges.push(stage_start..pipeline_range.end);
            let stages: Vec<_> = stage_ranges
                .into_iter()
                .filter_map(|range| {
                    let raw = command.get(range.clone())?;
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return None;
                    }
                    let leading_bytes = raw.len() - raw.trim_start().len();
                    let start = range.start + leading_bytes;
                    Some((trimmed, start..start + trimmed.len()))
                })
                .collect();
            for consumer_index in 1..stages.len() {
                let (consumer, consumer_origin) = &stages[consumer_index];
                if has_explicit_stdin_redirect(consumer) {
                    continue;
                }
                let Some(mode) = shell_input_mode(consumer) else {
                    continue;
                };
                match mode {
                    PipelineShellInputMode::ReadsStdin => {
                        let mut producer_index = consumer_index - 1;
                        while producer_index > 0
                            && is_literal_pipeline_passthrough(stages[producer_index].0)
                        {
                            producer_index -= 1;
                        }
                        let (producer, producer_origin) = &stages[producer_index];
                        let fact = match static_producer_source(producer) {
                            ProducerSource::Static(source) => source_fact(
                                source,
                                "POSIX shell executes source received from a pipeline",
                                inherited_automated_stdin,
                                producer_origin.clone(),
                                max_payload_bytes,
                            ),
                            ProducerSource::File(path) => {
                                let _ = path;
                                diagnostic_fact(
                                    "POSIX shell reads executable pipeline source from a file that dcg cannot verify without a race",
                                    producer_origin.clone(),
                                )
                            }
                            ProducerSource::Unverified => diagnostic_fact(
                                "POSIX shell receives executable pipeline source that dcg cannot statically verify",
                                producer_origin.clone(),
                            ),
                        };
                        push_bounded_fact(facts, fact);
                    }
                    PipelineShellInputMode::Unverified => push_bounded_fact(
                        facts,
                        diagnostic_fact(
                            "POSIX shell pipeline mode cannot be statically verified",
                            consumer_origin.clone(),
                        ),
                    ),
                    PipelineShellInputMode::DoesNotReadStdin => {}
                }
            }
        }
        pending.extend(node.children());
        if facts.len() > MAX_EXECUTABLE_TEXT_SOURCES {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AnalyzerOrigin, CoreShellAnalysis, CoreShellFact, PosixHostArgsAnalysis,
        PosixShellHostAnalyzer, ShellSourceAnalyzer,
    };
    use crate::normalize::ShellDialect;
    use crate::packs::AnalyzeArgs;
    use std::borrow::Cow;

    fn argv(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    fn assert_analyze_args<T: AnalyzeArgs>(analyzer: &T, args: &[String]) {
        let _ = analyzer.analyze_args(args);
    }

    #[test]
    fn posix_host_analyzer_implements_exact_shared_port_and_borrows_inline_payload() {
        let args = argv(&["-eu", "-c", "rm -r ./tree", "worker"]);
        let analyzer = PosixShellHostAnalyzer;

        assert_analyze_args(&analyzer, &args);
        let PosixHostArgsAnalysis::Inline { payload, arguments } = analyzer.analyze_args(&args)
        else {
            panic!("expected a borrowed inline payload");
        };

        assert_eq!(payload, args[2]);
        assert!(std::ptr::eq(payload.as_ptr(), args[2].as_ptr()));
        assert_eq!(arguments, &args[3..]);
        assert!(std::ptr::eq(arguments.as_ptr(), args[3..].as_ptr()));
    }

    #[test]
    fn posix_host_analyzer_distinguishes_stdin_script_and_exit_only_modes() {
        assert!(matches!(
            PosixShellHostAnalyzer.analyze_args(&argv(&["-s", "worker"])),
            PosixHostArgsAnalysis::ReadsStdin
        ));
        assert!(matches!(
            PosixShellHostAnalyzer.analyze_args(&argv(&["script.sh", "worker"])),
            PosixHostArgsAnalysis::ScriptOperand { .. }
        ));
        assert!(matches!(
            PosixShellHostAnalyzer.analyze_args(&argv(&["--version"])),
            PosixHostArgsAnalysis::ExitOnly
        ));
        assert!(matches!(
            PosixShellHostAnalyzer.analyze_args(&argv(&["-o"])),
            PosixHostArgsAnalysis::ApplicableButUnverified(_)
        ));
    }

    #[test]
    fn inline_launcher_analysis_returns_owned_source_with_input_local_origin() {
        let command = "écho safe; b'a'sh -c 'rm -r ./tree'";
        let CoreShellAnalysis::Facts(facts) =
            ShellSourceAnalyzer.analyze_inline_launchers(command, ShellDialect::Posix, 4096, false)
        else {
            panic!("expected one inline source fact");
        };
        let [CoreShellFact::Source(source)] = facts.as_slice() else {
            panic!("expected exactly one verified source");
        };

        assert_eq!(source.source, "rm -r ./tree");
        assert!(matches!(source.source, Cow::Owned(_)));
        assert_eq!(source.context, "obfuscated bash inline launcher");
        assert_eq!(&command[source.origin.clone()], "b'a'sh -c 'rm -r ./tree'");
        assert!(command.is_char_boundary(source.origin.start));
        assert_eq!(source.nested_source_origin, 0..source.source.len());
        assert!(!source.automated_stdin);
    }

    #[test]
    fn inline_launcher_analysis_preserves_ordered_unverified_reasons_and_origins() {
        for (command, reason) in [
            (
                "$shell -c 'rm -r ./tree'",
                "a dynamically assembled executable is followed by an inline-code flag",
            ),
            (
                "p'y'thon -c 'import os'",
                "obfuscated inline python source requires language-aware extraction",
            ),
            (
                "b'a'sh -c",
                "obfuscated inline bash launcher has no payload",
            ),
        ] {
            let CoreShellAnalysis::Facts(facts) = ShellSourceAnalyzer.analyze_inline_launchers(
                command,
                ShellDialect::Posix,
                4096,
                false,
            ) else {
                panic!("expected an unverified fact for {command:?}");
            };
            let [CoreShellFact::Unverified(diagnostic)] = facts.as_slice() else {
                panic!("expected exactly one diagnostic for {command:?}");
            };
            assert_eq!(diagnostic.origin, AnalyzerOrigin::CoreInlineLauncher);
            assert_eq!(diagnostic.reason, reason);
            assert_eq!(diagnostic.source_span, Some(0..command.len()));
        }
    }

    #[test]
    fn inline_launcher_analysis_enforces_bounds_and_reuses_stdin_provenance() {
        let command = "printf yes | b'a'sh -c 'rm -ri ./tree'";
        let CoreShellAnalysis::Facts(facts) =
            ShellSourceAnalyzer.analyze_inline_launchers(command, ShellDialect::Posix, 4096, false)
        else {
            panic!("expected one inline source fact");
        };
        let [CoreShellFact::Source(source)] = facts.as_slice() else {
            panic!("expected exactly one verified source");
        };
        assert!(source.automated_stdin);

        let CoreShellAnalysis::Facts(facts) = ShellSourceAnalyzer.analyze_inline_launchers(
            "b'a'sh -c '12345'",
            ShellDialect::Posix,
            4,
            false,
        ) else {
            panic!("expected a bounded diagnostic");
        };
        let [CoreShellFact::Unverified(diagnostic)] = facts.as_slice() else {
            panic!("expected exactly one bounded diagnostic");
        };
        assert_eq!(
            diagnostic.reason,
            "embedded launcher command exceeds the 4-byte analysis limit"
        );
    }

    #[test]
    fn ordinary_or_wrong_dialect_commands_are_not_inline_launcher_facts() {
        for (command, dialect) in [
            ("bash -c 'echo safe'", ShellDialect::Posix),
            ("$(printf psql) -X -c 'SELECT 1'", ShellDialect::Posix),
            ("b'a'sh -c 'echo safe'", ShellDialect::PowerShell),
        ] {
            assert_eq!(
                ShellSourceAnalyzer.analyze_inline_launchers(command, dialect, 4096, false),
                CoreShellAnalysis::NotApplicable
            );
        }
    }

    #[test]
    fn executable_sources_collect_static_eval_and_pipeline_shell_source_in_order() {
        let command = "eval 'printf ok'; echo 'rm -r ./tree' | sh";
        let CoreShellAnalysis::Facts(facts) = ShellSourceAnalyzer.collect_executable_sources(
            command,
            ShellDialect::Posix,
            4096,
            false,
        ) else {
            panic!("expected eval and pipeline source facts");
        };
        let [CoreShellFact::Source(eval), CoreShellFact::Source(pipeline)] = facts.as_slice()
        else {
            panic!("expected two ordered verified sources: {facts:?}");
        };

        assert_eq!(eval.source, "printf ok");
        assert_eq!(
            eval.context,
            "POSIX eval executes an embedded shell command"
        );
        assert_eq!(&command[eval.origin.clone()], "eval 'printf ok'");
        assert_eq!(pipeline.source, "rm -r ./tree");
        assert_eq!(
            pipeline.context,
            "POSIX shell executes source received from a pipeline"
        );
        assert!(matches!(eval.source, Cow::Owned(_)));
        assert!(matches!(pipeline.source, Cow::Owned(_)));
    }

    #[test]
    fn executable_sources_fail_closed_for_dynamic_eval_and_unmodeled_producers() {
        for (command, reason) in [
            (
                "eval \"r${X} -r ./tree\"",
                "POSIX eval receives source that dcg cannot statically verify",
            ),
            (
                "cat payload.sh | dash",
                "POSIX shell reads executable pipeline source from a file that dcg cannot verify without a race",
            ),
            (
                "echo \"$DCG_SOURCE\" | sh",
                "POSIX shell receives executable pipeline source that dcg cannot statically verify",
            ),
            (
                "echo safe | bash -o",
                "POSIX shell pipeline mode cannot be statically verified",
            ),
        ] {
            let CoreShellAnalysis::Facts(facts) = ShellSourceAnalyzer.collect_executable_sources(
                command,
                ShellDialect::Posix,
                4096,
                false,
            ) else {
                panic!("expected an executable-source diagnostic for {command:?}");
            };
            let [CoreShellFact::Unverified(diagnostic)] = facts.as_slice() else {
                panic!("expected exactly one diagnostic for {command:?}: {facts:?}");
            };
            assert_eq!(diagnostic.origin, AnalyzerOrigin::CoreExecutableSource);
            assert_eq!(diagnostic.reason, reason);
            assert!(diagnostic.source_span.is_some());
        }
    }

    #[test]
    fn pipeline_shell_modes_preserve_code_data_and_exit_distinctions() {
        for command in [
            "echo 'rm -r ./tree' | cat",
            "echo 'rm -r ./tree' | sh -c 'cat'",
            "echo 'rm -r ./tree' | sh script.sh",
            "echo 'rm -r ./tree' | bash --help",
            "echo 'rm -r ./tree' | zsh --version",
            "echo 'rm -r ./tree' | sh < script.sh",
            "echo 'rm -r ./tree' | sh 0< script.sh",
        ] {
            assert_eq!(
                ShellSourceAnalyzer.collect_executable_sources(
                    command,
                    ShellDialect::Posix,
                    4096,
                    false,
                ),
                CoreShellAnalysis::NotApplicable,
                "pipeline bytes are data or overridden for {command:?}"
            );
        }

        for command in [
            "echo 'rm -r ./tree' | sh",
            "echo 'rm -r ./tree' | bash -s worker",
            "echo 'rm -r ./tree' | dash -",
            "echo 'rm -r ./tree' | sh 2< errors.txt",
            "echo 'rm -r ./tree' | sh 3< side-input.txt",
        ] {
            assert!(matches!(
                ShellSourceAnalyzer.collect_executable_sources(
                    command,
                    ShellDialect::Posix,
                    4096,
                    false,
                ),
                CoreShellAnalysis::Facts(_)
            ));
        }
    }

    #[test]
    fn executable_sources_enforce_payload_and_fact_bounds() {
        let CoreShellAnalysis::Facts(facts) = ShellSourceAnalyzer.collect_executable_sources(
            "eval '12345'",
            ShellDialect::Posix,
            4,
            false,
        ) else {
            panic!("expected a payload-bound diagnostic");
        };
        let [CoreShellFact::Unverified(diagnostic)] = facts.as_slice() else {
            panic!("expected exactly one bounded diagnostic");
        };
        assert_eq!(
            diagnostic.reason,
            "executable text source exceeds dcg's bounded static-analysis limit"
        );

        assert_eq!(
            ShellSourceAnalyzer.collect_executable_sources(
                "eval 'printf safe'",
                ShellDialect::PowerShell,
                4096,
                false,
            ),
            CoreShellAnalysis::NotApplicable
        );
    }
}
