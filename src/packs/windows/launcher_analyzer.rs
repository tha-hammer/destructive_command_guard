//! Static analysis for PowerShell, pwsh, and cmd launcher envelopes.

use crate::normalize::{
    NormalizeTokenKind, ShellDialect, ShellTokenDecoder, ShellTokenRole, strip_wrapper_prefixes,
    tokenize_for_shell_dialect,
};
use crate::packs::{AnalyzeArgs, split_command_segments_in_dialect};
use std::borrow::Cow;
use std::ops::Range;

const MAX_WINDOWS_LAUNCHER_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_WINDOWS_ENCODED_UTF16_BYTES: usize = MAX_WINDOWS_LAUNCHER_PAYLOAD_BYTES * 2;
const MAX_WINDOWS_ENCODED_CHARS: usize = 4 * MAX_WINDOWS_ENCODED_UTF16_BYTES.div_ceil(3);

/// Analyzer operation that produced a launcher diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnalyzerOrigin {
    /// Windows launcher discovery or payload classification.
    WindowsLauncher,
}

/// One verified nested Windows launcher source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherEnvelope<'src> {
    /// Static nested source, owned whenever shell decoding or reconstruction changed it.
    pub source: Cow<'src, str>,
    /// Proven shell dialect for the nested source.
    pub dialect: ShellDialect,
    /// Stable human-readable launcher context.
    pub launcher: &'static str,
    /// Half-open origin range in the current analyzer input.
    pub origin: Range<usize>,
    /// Zero-based range covering the nested source's own coordinate root.
    pub nested_source_origin: Range<usize>,
}

/// Fail-closed fact for a recognized but unverifiable Windows launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherDiagnostic<'src> {
    /// Analyzer operation that emitted this diagnostic.
    pub origin: AnalyzerOrigin,
    /// Exact legacy reason text.
    pub reason: Cow<'src, str>,
    /// Half-open origin range in the current analyzer input when available.
    pub source_span: Option<Range<usize>>,
}

/// Pack-owned launcher discovery facts consumed by the evaluator adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LauncherAnalysis<'src> {
    /// No Windows launcher envelope is present.
    NotApplicable,
    /// One or more launcher envelopes were reconstructed successfully.
    Verified {
        envelopes: Vec<LauncherEnvelope<'src>>,
        all_segments_are_envelopes: bool,
    },
    /// A launcher-shaped segment cannot be verified statically.
    ApplicableButUnverified(LauncherDiagnostic<'src>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LauncherParse<'src> {
    NotLauncher,
    Envelope(LauncherEnvelope<'src>),
    Unverified(Cow<'src, str>),
}

/// Zero-sized classifier for arguments following a PowerShell or pwsh executable.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PowerShellHostAnalyzer;

/// Zero-sized classifier for arguments following a cmd executable.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CmdHostAnalyzer;

/// Three-way result of classifying one recognized Windows host's argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostArgsAnalysis<'args> {
    /// The host argv contains no executable inline payload.
    NoExecutablePayload,
    /// The host argv statically selects one executable payload surface.
    Verified(HostPayload<'args>),
    /// The host shape is applicable but its payload cannot be classified safely.
    ApplicableButUnverified(Cow<'args, str>),
}

/// Borrowed executable payload selected by a Windows host's argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostPayload<'args> {
    /// Words following PowerShell's `-Command` selector.
    PowerShellCommand { words: &'args [String] },
    /// The single token following PowerShell's `-EncodedCommand` selector.
    PowerShellEncodedCommand { encoded: &'args str },
    /// Words following cmd's `/c` or `/k` selector.
    CmdCommand {
        words: &'args [String],
        keep_open: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PowerShellHostOption {
    Command,
    EncodedCommand,
    NoValue,
    Value,
    Unknown,
}

const POWERSHELL_NO_VALUE_OPTIONS: &[&str] = &[
    "help",
    "interactive",
    "login",
    "mta",
    "noexit",
    "nologo",
    "noninteractive",
    "noprofile",
    "noprofileloadtime",
    "sshservermode",
    "sta",
];

const POWERSHELL_VALUE_OPTIONS: &[&str] = &[
    "configurationfile",
    "configurationname",
    "custompipename",
    "executionpolicy",
    "inputformat",
    "outputformat",
    "settingsfile",
    "version",
    "windowstyle",
    "workingdirectory",
];

fn powershell_host_option(decoded: &str) -> PowerShellHostOption {
    let Some(name) = decoded.strip_prefix('-') else {
        return PowerShellHostOption::Unknown;
    };
    let name = name.to_ascii_lowercase();
    if !name.is_empty() && "command".starts_with(&name) {
        return PowerShellHostOption::Command;
    }
    if !name.is_empty() && "encodedcommand".starts_with(&name) {
        return PowerShellHostOption::EncodedCommand;
    }

    if POWERSHELL_NO_VALUE_OPTIONS.contains(&name.as_str()) {
        return PowerShellHostOption::NoValue;
    }

    if POWERSHELL_VALUE_OPTIONS.contains(&name.as_str()) {
        return PowerShellHostOption::Value;
    }

    let mut matches = POWERSHELL_NO_VALUE_OPTIONS
        .iter()
        .map(|candidate| (*candidate, PowerShellHostOption::NoValue))
        .chain(
            POWERSHELL_VALUE_OPTIONS
                .iter()
                .map(|candidate| (*candidate, PowerShellHostOption::Value)),
        )
        .filter(|(candidate, _)| candidate.starts_with(name.as_str()));
    let Some((_, option)) = matches.next() else {
        return PowerShellHostOption::Unknown;
    };
    if matches.next().is_some() {
        PowerShellHostOption::Unknown
    } else {
        option
    }
}

fn shell_word_value(raw: &str, dialect: ShellDialect) -> Option<Cow<'_, str>> {
    let mut decoder = ShellTokenDecoder::new(dialect);
    decoder.decode(raw, ShellTokenRole::Syntax)
}

fn powershell_host_option_value(raw: &str, outer_dialect: ShellDialect) -> Option<Cow<'_, str>> {
    if outer_dialect != ShellDialect::PowerShell {
        return shell_word_value(raw, outer_dialect);
    }

    let raw = raw.trim();
    let quoted = matches!(raw.as_bytes().first(), Some(b'\'' | b'"'));
    if !quoted && raw.contains('`') {
        let first_byte_escape = raw.starts_with("-`");
        let only_continuations = {
            let bytes = raw.as_bytes();
            let mut index = 0usize;
            let mut valid = true;
            while index < bytes.len() {
                if bytes[index] != b'`' {
                    index += 1;
                    continue;
                }
                if (index == 1 && bytes.first() == Some(&b'-'))
                    || bytes.get(index + 1) == Some(&b'\n')
                {
                    index += 2;
                } else if bytes.get(index + 1) == Some(&b'\r')
                    && bytes.get(index + 2) == Some(&b'\n')
                {
                    index += 3;
                } else {
                    valid = false;
                    break;
                }
            }
            valid
        };
        if !first_byte_escape && !only_continuations {
            return None;
        }
    }

    shell_word_value(raw, outer_dialect)
}

fn decode_shell_words(words: &[&str], dialect: ShellDialect) -> Vec<String> {
    let mut decoder = ShellTokenDecoder::new(dialect);
    words
        .iter()
        .filter_map(|raw| decoder.decode(raw, ShellTokenRole::Syntax))
        .map(Cow::into_owned)
        .collect()
}

fn decode_powershell_host_args(
    words: &[&str],
    outer_dialect: ShellDialect,
) -> (Vec<String>, Option<usize>) {
    let mut decoded = Vec::with_capacity(words.len().saturating_sub(1));
    let mut index = 1usize;
    let mut raw_payload_start = None;
    while let Some(raw) = words.get(index) {
        let Some(option) = powershell_host_option_value(raw, outer_dialect) else {
            decoded.push((*raw).to_string());
            break;
        };
        let option_kind = powershell_host_option(&option);
        decoded.push(option.into_owned());
        match option_kind {
            PowerShellHostOption::Command | PowerShellHostOption::EncodedCommand => {
                raw_payload_start = Some(index + 1);
                decoded.extend(decode_shell_words(&words[index + 1..], outer_dialect));
                break;
            }
            PowerShellHostOption::NoValue => index += 1,
            PowerShellHostOption::Value => {
                if let Some(value) = words.get(index + 1) {
                    decoded.push((*value).to_string());
                }
                index += 2;
            }
            PowerShellHostOption::Unknown => break,
        }
    }
    (decoded, raw_payload_start)
}

impl AnalyzeArgs for PowerShellHostAnalyzer {
    type Analysis<'args> = HostArgsAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        let mut index = 0usize;
        while let Some(raw) = args.get(index) {
            match powershell_host_option(raw) {
                PowerShellHostOption::Command => {
                    let Some(words) = args.get(index + 1..).filter(|words| !words.is_empty())
                    else {
                        return HostArgsAnalysis::ApplicableButUnverified(Cow::Borrowed(
                            "PowerShell -Command has no statically inspectable payload",
                        ));
                    };
                    if words.first().is_some_and(|word| word == "-") {
                        return HostArgsAnalysis::ApplicableButUnverified(Cow::Borrowed(
                            "PowerShell -Command - executes commands read dynamically from stdin",
                        ));
                    }
                    return HostArgsAnalysis::Verified(HostPayload::PowerShellCommand { words });
                }
                PowerShellHostOption::EncodedCommand => {
                    let Some(encoded) = args.get(index + 1) else {
                        return HostArgsAnalysis::ApplicableButUnverified(Cow::Borrowed(
                            "PowerShell -EncodedCommand has no payload",
                        ));
                    };
                    return HostArgsAnalysis::Verified(HostPayload::PowerShellEncodedCommand {
                        encoded,
                    });
                }
                PowerShellHostOption::NoValue => index += 1,
                PowerShellHostOption::Value => {
                    if args.get(index + 1).is_none() {
                        return HostArgsAnalysis::ApplicableButUnverified(Cow::Owned(format!(
                            "PowerShell host option {raw:?} is missing its value"
                        )));
                    }
                    index += 2;
                }
                PowerShellHostOption::Unknown => {
                    if raw.starts_with('-') {
                        return HostArgsAnalysis::ApplicableButUnverified(Cow::Owned(format!(
                            "PowerShell host option {raw:?} is unknown or ambiguous"
                        )));
                    }
                    return HostArgsAnalysis::NoExecutablePayload;
                }
            }
        }
        HostArgsAnalysis::NoExecutablePayload
    }
}

fn cmd_switch_is_non_executing(option: &str) -> bool {
    matches!(option, "/d" | "/q" | "/a" | "/u" | "/s" | "/?")
        || ["/e:", "/f:", "/v:"]
            .iter()
            .any(|prefix| option.starts_with(prefix))
}

impl AnalyzeArgs for CmdHostAnalyzer {
    type Analysis<'args> = HostArgsAnalysis<'args>;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args> {
        let mut index = 0usize;
        while let Some(raw) = args.get(index) {
            let option = raw.to_ascii_lowercase();
            if matches!(option.as_str(), "/c" | "/k") {
                let Some(words) = args.get(index + 1..).filter(|words| !words.is_empty()) else {
                    return HostArgsAnalysis::ApplicableButUnverified(Cow::Owned(format!(
                        "cmd {option} has no statically inspectable payload"
                    )));
                };
                return HostArgsAnalysis::Verified(HostPayload::CmdCommand {
                    words,
                    keep_open: option == "/k",
                });
            }
            if !cmd_switch_is_non_executing(&option) {
                if option.starts_with('/') {
                    return HostArgsAnalysis::ApplicableButUnverified(Cow::Owned(format!(
                        "cmd host switch {raw:?} is unknown"
                    )));
                }
                return HostArgsAnalysis::NoExecutablePayload;
            }
            index += 1;
        }
        HostArgsAnalysis::NoExecutablePayload
    }
}

fn launcher_executable_name(raw: &str, dialect: ShellDialect) -> Option<String> {
    let decoded = shell_word_value(raw, dialect)?;
    let basename = decoded.rsplit(['/', '\\']).next()?;
    let basename = basename.to_ascii_lowercase();
    Some(
        basename
            .strip_suffix(".exe")
            .unwrap_or(&basename)
            .to_string(),
    )
}

fn is_windows_launcher_name(name: &str) -> bool {
    matches!(name, "powershell" | "pwsh" | "cmd")
}

fn dynamic_template_matches(template: &str, candidate: &str) -> bool {
    let template = template
        .replace(crate::packs::core::git::POSIX_DYNAMIC_QUOTED, "\0")
        .replace(crate::packs::core::git::POSIX_DYNAMIC_UNQUOTED, "\0")
        .to_ascii_lowercase();
    if !template.contains('\0') {
        return template == candidate;
    }

    let starts_with_wildcard = template.starts_with('\0');
    let ends_with_wildcard = template.ends_with('\0');
    let fragments: Vec<&str> = template
        .split('\0')
        .filter(|part| !part.is_empty())
        .collect();
    let mut cursor = 0usize;
    for (index, fragment) in fragments.iter().enumerate() {
        if index == 0 && !starts_with_wildcard {
            if !candidate.starts_with(fragment) {
                return false;
            }
            cursor = fragment.len();
            continue;
        }
        let Some(offset) = candidate[cursor..].find(fragment) else {
            return false;
        };
        cursor += offset + fragment.len();
    }
    ends_with_wildcard || cursor == candidate.len()
}

fn posix_dynamic_view_may_launch_windows_shell(command: &str) -> bool {
    let tokens = tokenize_for_shell_dialect(command, ShellDialect::Posix);
    let Some(raw) = tokens
        .iter()
        .find(|token| token.kind == NormalizeTokenKind::Word)
        .and_then(|token| token.text(command))
    else {
        return false;
    };
    let Some(template) = shell_word_value(raw, ShellDialect::Posix) else {
        return false;
    };
    ["powershell", "pwsh", "cmd"]
        .iter()
        .any(|candidate| dynamic_template_matches(&template, candidate))
}

fn unresolved_posix_segment_may_launch_windows_shell(command: &str) -> bool {
    let tokens = tokenize_for_shell_dialect(command, ShellDialect::Posix);
    let Some(raw) = tokens
        .iter()
        .find(|token| token.kind == NormalizeTokenKind::Word)
        .and_then(|token| token.text(command))
    else {
        return false;
    };
    if launcher_executable_name(raw, ShellDialect::Posix)
        .is_some_and(|name| is_windows_launcher_name(&name))
    {
        return true;
    }
    let first_substitution = raw.find("$(").into_iter().chain(raw.find('`')).min();
    let Some(first_substitution) = first_substitution else {
        return false;
    };
    let prefix = shell_word_value(&raw[..first_substitution], ShellDialect::Posix)
        .unwrap_or_else(|| Cow::Borrowed(&raw[..first_substitution]))
        .to_ascii_lowercase();
    ["powershell", "pwsh", "cmd"]
        .iter()
        .any(|candidate| candidate.starts_with(&prefix))
}

fn raw_payload_is_outer_powershell_script_block(
    words: &[&str],
    start: usize,
    outer_dialect: ShellDialect,
) -> bool {
    if outer_dialect != ShellDialect::PowerShell {
        return false;
    }
    let Some(first) = words.get(start).map(|word| word.trim_start()) else {
        return false;
    };
    let Some(last) = words.last().map(|word| word.trim_end()) else {
        return false;
    };
    first.starts_with('{') && last.ends_with('}')
}

fn trim_powershell_script_block(command: &str) -> &str {
    let command = command.trim();
    command
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .map(str::trim)
        .unwrap_or(command)
}

fn powershell_payload_is_dynamic(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut index = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while index < bytes.len() {
        match bytes[index] {
            b'`' if !in_single => {
                index = (index + 2).min(bytes.len());
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'$' if !in_single => return true,
            _ => {}
        }
        index += 1;
    }
    false
}

fn cmd_payload_is_dynamic(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'^' {
            index = (index + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[index], b'%' | b'!') {
            let delimiter = bytes[index];
            if bytes[index + 1..].contains(&delimiter)
                || delimiter == b'%' && bytes.get(index + 1).is_some_and(u8::is_ascii_alphanumeric)
            {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn validate_launcher_payload<'src>(
    command: Cow<'src, str>,
    dialect: ShellDialect,
    max_payload_bytes: usize,
) -> Result<Cow<'src, str>, String> {
    let command = match command {
        Cow::Borrowed(value) => Cow::Borrowed(value.trim()),
        Cow::Owned(value) => Cow::Owned(value.trim().to_string()),
    };
    if command.is_empty() {
        return Err("embedded launcher command is empty".to_string());
    }
    if command.len() > max_payload_bytes {
        return Err(format!(
            "embedded launcher command exceeds the {max_payload_bytes}-byte analysis limit"
        ));
    }
    let dynamic = match dialect {
        ShellDialect::PowerShell => powershell_payload_is_dynamic(&command),
        ShellDialect::Cmd => cmd_payload_is_dynamic(&command),
        ShellDialect::Posix | ShellDialect::Unknown => false,
    };
    if dynamic {
        return Err(format!(
            "embedded {dialect:?} launcher command contains runtime expansion that dcg cannot statically verify"
        ));
    }
    Ok(command)
}

fn decode_powershell_encoded_payload(
    encoded: &str,
    max_payload_bytes: usize,
) -> Result<String, String> {
    use base64::Engine;

    if encoded.is_empty() {
        return Err("PowerShell -EncodedCommand payload is empty".to_string());
    }
    if encoded.len() > MAX_WINDOWS_ENCODED_CHARS {
        return Err(format!(
            "PowerShell -EncodedCommand token exceeds the {MAX_WINDOWS_ENCODED_CHARS}-character limit"
        ));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| {
            "PowerShell -EncodedCommand payload is not valid standard base64".to_string()
        })?;
    if bytes.len() > MAX_WINDOWS_ENCODED_UTF16_BYTES {
        return Err(format!(
            "PowerShell -EncodedCommand UTF-16 payload exceeds the {MAX_WINDOWS_ENCODED_UTF16_BYTES}-byte limit"
        ));
    }
    if bytes.len() % 2 != 0 {
        return Err("PowerShell -EncodedCommand payload has odd UTF-16LE length".to_string());
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let decoded = String::from_utf16(&units)
        .map_err(|_| "PowerShell -EncodedCommand payload is not valid UTF-16LE".to_string())?;
    if decoded.contains('\0') {
        return Err("PowerShell -EncodedCommand payload contains NUL".to_string());
    }
    validate_launcher_payload(
        Cow::Owned(decoded),
        ShellDialect::PowerShell,
        max_payload_bytes,
    )
    .map(Cow::into_owned)
}

fn envelope<'src>(
    source: Cow<'src, str>,
    dialect: ShellDialect,
    launcher: &'static str,
    origin: Range<usize>,
) -> LauncherEnvelope<'src> {
    let nested_source_origin = 0..source.len();
    LauncherEnvelope {
        source,
        dialect,
        launcher,
        origin,
        nested_source_origin,
    }
}

fn parse_powershell_launcher<'src>(
    words: &[&str],
    outer_dialect: ShellDialect,
    max_payload_bytes: usize,
    origin: Range<usize>,
) -> LauncherParse<'src> {
    let (args, raw_payload_start) = decode_powershell_host_args(words, outer_dialect);
    match PowerShellHostAnalyzer.analyze_args(&args) {
        HostArgsAnalysis::NoExecutablePayload => LauncherParse::NotLauncher,
        HostArgsAnalysis::ApplicableButUnverified(reason) => {
            LauncherParse::Unverified(Cow::Owned(reason.into_owned()))
        }
        HostArgsAnalysis::Verified(HostPayload::PowerShellCommand { words: payload }) => {
            let mut command = payload.join(" ");
            if raw_payload_start.is_some_and(|start| {
                raw_payload_is_outer_powershell_script_block(words, start, outer_dialect)
            }) {
                command = trim_powershell_script_block(&command).to_string();
            }
            match validate_launcher_payload(
                Cow::Owned(command),
                ShellDialect::PowerShell,
                max_payload_bytes,
            ) {
                Ok(source) => LauncherParse::Envelope(envelope(
                    source,
                    ShellDialect::PowerShell,
                    "PowerShell -Command",
                    origin,
                )),
                Err(reason) => LauncherParse::Unverified(Cow::Owned(reason)),
            }
        }
        HostArgsAnalysis::Verified(HostPayload::PowerShellEncodedCommand { encoded }) => {
            match decode_powershell_encoded_payload(encoded, max_payload_bytes) {
                Ok(source) => LauncherParse::Envelope(envelope(
                    Cow::Owned(source),
                    ShellDialect::PowerShell,
                    "PowerShell -EncodedCommand",
                    origin,
                )),
                Err(reason) => LauncherParse::Unverified(Cow::Owned(reason)),
            }
        }
        HostArgsAnalysis::Verified(HostPayload::CmdCommand { .. }) => LauncherParse::NotLauncher,
    }
}

fn parse_cmd_launcher<'src>(
    words: &[&str],
    outer_dialect: ShellDialect,
    max_payload_bytes: usize,
    origin: Range<usize>,
) -> LauncherParse<'src> {
    let args = decode_shell_words(&words[1..], outer_dialect);
    match CmdHostAnalyzer.analyze_args(&args) {
        HostArgsAnalysis::NoExecutablePayload => LauncherParse::NotLauncher,
        HostArgsAnalysis::ApplicableButUnverified(reason) => {
            LauncherParse::Unverified(Cow::Owned(reason.into_owned()))
        }
        HostArgsAnalysis::Verified(HostPayload::CmdCommand { words, keep_open }) => {
            match validate_launcher_payload(
                Cow::Owned(words.join(" ")),
                ShellDialect::Cmd,
                max_payload_bytes,
            ) {
                Ok(source) => LauncherParse::Envelope(envelope(
                    source,
                    ShellDialect::Cmd,
                    if keep_open { "cmd /k" } else { "cmd /c" },
                    origin,
                )),
                Err(reason) => LauncherParse::Unverified(Cow::Owned(reason)),
            }
        }
        HostArgsAnalysis::Verified(
            HostPayload::PowerShellCommand { .. } | HostPayload::PowerShellEncodedCommand { .. },
        ) => LauncherParse::NotLauncher,
    }
}

fn parse_windows_launcher_segment<'src>(
    segment: &'src str,
    outer_dialect: ShellDialect,
    max_payload_bytes: usize,
    origin: Range<usize>,
) -> LauncherParse<'src> {
    let segment = segment.trim();
    let segment = segment
        .strip_prefix('&')
        .filter(|rest| rest.chars().next().is_some_and(char::is_whitespace))
        .map(str::trim_start)
        .unwrap_or(segment);

    if outer_dialect == ShellDialect::Cmd {
        if let Some(command) = segment.strip_prefix('@') {
            return match validate_launcher_payload(
                Cow::Borrowed(command.trim_start()),
                ShellDialect::Cmd,
                max_payload_bytes,
            ) {
                Ok(source) => LauncherParse::Envelope(envelope(
                    source,
                    ShellDialect::Cmd,
                    "cmd @ echo-suppressed command",
                    origin,
                )),
                Err(reason) => LauncherParse::Unverified(Cow::Owned(reason)),
            };
        }
    }

    let stripped_posix =
        (outer_dialect == ShellDialect::Posix).then(|| strip_wrapper_prefixes(segment));
    let segment = stripped_posix
        .as_ref()
        .map_or(segment, |stripped| stripped.normalized.as_ref());
    let mut static_substitution = None;
    if outer_dialect == ShellDialect::Posix && (segment.contains("$(") || segment.contains('`')) {
        match crate::packs::core::git::posix_substitution_view(segment) {
            Ok(view) if view.has_dynamic => {
                if posix_dynamic_view_may_launch_windows_shell(&view.command) {
                    return LauncherParse::Unverified(Cow::Borrowed(
                        "POSIX command substitution dynamically assembles a shell launcher",
                    ));
                }
            }
            Ok(view) => static_substitution = Some(view.command),
            Err(()) => {
                if unresolved_posix_segment_may_launch_windows_shell(segment) {
                    return LauncherParse::Unverified(Cow::Borrowed(
                        "POSIX shell launcher assembly cannot be statically verified",
                    ));
                }
            }
        }
    }
    let segment = static_substitution.as_deref().unwrap_or(segment);
    let tokens = tokenize_for_shell_dialect(segment, outer_dialect);
    if tokens
        .iter()
        .any(|token| token.kind == NormalizeTokenKind::Separator)
    {
        return LauncherParse::NotLauncher;
    }
    let words: Vec<&str> = tokens
        .iter()
        .filter(|token| token.kind == NormalizeTokenKind::Word)
        .filter_map(|token| token.text(segment))
        .collect();
    let Some(executable) = words
        .first()
        .and_then(|raw| launcher_executable_name(raw, outer_dialect))
    else {
        return LauncherParse::NotLauncher;
    };
    match executable.as_str() {
        "powershell" | "pwsh" => {
            parse_powershell_launcher(&words, outer_dialect, max_payload_bytes, origin)
        }
        "cmd" => parse_cmd_launcher(&words, outer_dialect, max_payload_bytes, origin),
        "call" if outer_dialect == ShellDialect::Cmd => {
            let decoded = decode_shell_words(&words[1..], outer_dialect);
            if decoded.is_empty() {
                return LauncherParse::Unverified(Cow::Borrowed(
                    "cmd call has no statically inspectable payload",
                ));
            }
            match validate_launcher_payload(
                Cow::Owned(decoded.join(" ")),
                ShellDialect::Cmd,
                max_payload_bytes,
            ) {
                Ok(source) => {
                    LauncherParse::Envelope(envelope(source, ShellDialect::Cmd, "cmd call", origin))
                }
                Err(reason) => LauncherParse::Unverified(Cow::Owned(reason)),
            }
        }
        _ => LauncherParse::NotLauncher,
    }
}

fn segment_origin(command: &str, segment: &str, search_start: usize) -> Range<usize> {
    let relative = command[search_start..].find(segment).unwrap_or(0);
    let start = search_start + relative;
    start..start + segment.len()
}

/// Analyze Windows launcher envelopes without performing recursive evaluation.
#[must_use]
pub(crate) fn analyze_windows_launchers(
    command: &str,
    outer_dialect: ShellDialect,
    max_payload_bytes: usize,
) -> LauncherAnalysis<'_> {
    let segments = split_command_segments_in_dialect(command, outer_dialect);
    let candidate_dialects: &[ShellDialect] = if outer_dialect == ShellDialect::Unknown {
        &[
            ShellDialect::Posix,
            ShellDialect::PowerShell,
            ShellDialect::Cmd,
        ]
    } else {
        std::slice::from_ref(&outer_dialect)
    };
    let mut envelopes = Vec::new();
    let mut all_segments_are_envelopes = !segments.is_empty();
    let mut search_start = 0usize;

    for segment in segments {
        let origin = segment_origin(command, segment, search_start);
        search_start = origin.end;
        let mut segment_envelopes = Vec::new();
        let mut unverified = None;
        for &candidate in candidate_dialects {
            match parse_windows_launcher_segment(
                segment,
                candidate,
                max_payload_bytes,
                origin.clone(),
            ) {
                LauncherParse::NotLauncher => {}
                LauncherParse::Envelope(envelope) => {
                    if !segment_envelopes.contains(&envelope) {
                        segment_envelopes.push(envelope);
                    }
                }
                LauncherParse::Unverified(reason) => unverified = Some(reason),
            }
        }
        if let Some(reason) = unverified {
            return LauncherAnalysis::ApplicableButUnverified(LauncherDiagnostic {
                origin: AnalyzerOrigin::WindowsLauncher,
                reason,
                source_span: Some(origin),
            });
        }
        if segment_envelopes.is_empty() {
            all_segments_are_envelopes = false;
        } else {
            envelopes.extend(segment_envelopes);
        }
    }

    if envelopes.is_empty() {
        LauncherAnalysis::NotApplicable
    } else {
        LauncherAnalysis::Verified {
            envelopes,
            all_segments_are_envelopes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AnalyzerOrigin, CmdHostAnalyzer, HostArgsAnalysis, HostPayload, LauncherAnalysis,
        PowerShellHostAnalyzer, analyze_windows_launchers,
    };
    use crate::normalize::ShellDialect;
    use crate::packs::AnalyzeArgs;
    use std::borrow::Cow;

    fn assert_analyze_args<T: AnalyzeArgs>(analyzer: &T, args: &[String]) {
        let _ = analyzer.analyze_args(args);
    }

    fn argv(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn powershell_host_analyzer_implements_exact_shared_port_and_borrows_payload() {
        let args = argv(&["-NoLogo", "-Command", "Remove-Item", "-Recurse", "tree"]);
        let analyzer = PowerShellHostAnalyzer;

        assert_analyze_args(&analyzer, &args);
        let HostArgsAnalysis::Verified(HostPayload::PowerShellCommand { words }) =
            analyzer.analyze_args(&args)
        else {
            panic!("expected a statically classified -Command payload");
        };

        assert_eq!(words, &args[2..]);
        assert!(std::ptr::eq(words.as_ptr(), args[2..].as_ptr()));
    }

    #[test]
    fn powershell_host_analyzer_classifies_encoded_and_value_taking_options() {
        let args = argv(&[
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            "UgBlAG0AbwB2AGUALQBJAHQAZQBtACAAdAByAGUAZQA=",
        ]);

        let HostArgsAnalysis::Verified(HostPayload::PowerShellEncodedCommand { encoded }) =
            PowerShellHostAnalyzer.analyze_args(&args)
        else {
            panic!("expected an encoded-command fact");
        };

        assert_eq!(encoded, args[3]);
        assert!(std::ptr::eq(encoded.as_ptr(), args[3].as_ptr()));
    }

    #[test]
    fn powershell_host_analyzer_preserves_no_payload_and_unverified_states() {
        assert_eq!(
            PowerShellHostAnalyzer.analyze_args(&argv(&["-NoLogo"])),
            HostArgsAnalysis::NoExecutablePayload
        );
        assert!(matches!(
            PowerShellHostAnalyzer.analyze_args(&argv(&["-Command"])),
            HostArgsAnalysis::ApplicableButUnverified(_)
        ));
        assert!(matches!(
            PowerShellHostAnalyzer.analyze_args(&argv(&["-NoP"])),
            HostArgsAnalysis::ApplicableButUnverified(_)
        ));
    }

    #[test]
    fn cmd_host_analyzer_implements_exact_shared_port_and_borrows_payload() {
        let args = argv(&["/d", "/s", "/c", "rd", "/s", "/q", "tree"]);
        let analyzer = CmdHostAnalyzer;

        assert_analyze_args(&analyzer, &args);
        let HostArgsAnalysis::Verified(HostPayload::CmdCommand { words, keep_open }) =
            analyzer.analyze_args(&args)
        else {
            panic!("expected a statically classified /c payload");
        };

        assert!(!keep_open);
        assert_eq!(words, &args[3..]);
        assert!(std::ptr::eq(words.as_ptr(), args[3..].as_ptr()));
    }

    #[test]
    fn cmd_host_analyzer_distinguishes_keep_open_and_unknown_switches() {
        let args = argv(&["/v:on", "/k", "echo", "ready"]);
        assert!(matches!(
            CmdHostAnalyzer.analyze_args(&args),
            HostArgsAnalysis::Verified(HostPayload::CmdCommand {
                keep_open: true,
                ..
            })
        ));
        assert!(matches!(
            CmdHostAnalyzer.analyze_args(&argv(&["/unknown", "value"])),
            HostArgsAnalysis::ApplicableButUnverified(_)
        ));
        assert_eq!(
            CmdHostAnalyzer.analyze_args(&argv(&["/q"])),
            HostArgsAnalysis::NoExecutablePayload
        );
    }

    #[test]
    fn launcher_discovery_recognizes_basenames_call_operators_and_multiple_segments() {
        let command =
            r#"& 'C:\Windows\System32\pwsh.exe' -Command Remove-Item; cmd.exe /c rd /s tree"#;
        let LauncherAnalysis::Verified {
            envelopes,
            all_segments_are_envelopes,
        } = analyze_windows_launchers(command, ShellDialect::PowerShell, 4096)
        else {
            panic!("expected two verified launcher envelopes");
        };

        assert!(all_segments_are_envelopes);
        assert_eq!(envelopes.len(), 2);
        assert_eq!(envelopes[0].source, "Remove-Item");
        assert_eq!(envelopes[0].dialect, ShellDialect::PowerShell);
        assert_eq!(envelopes[0].launcher, "PowerShell -Command");
        assert_eq!(envelopes[1].source, "rd /s tree");
        assert_eq!(envelopes[1].dialect, ShellDialect::Cmd);
        for envelope in &envelopes {
            assert_eq!(
                &command[envelope.origin.clone()],
                command.get(envelope.origin.clone()).unwrap()
            );
        }
    }

    #[test]
    fn launcher_discovery_distinguishes_mixed_and_not_applicable_commands() {
        let LauncherAnalysis::Verified {
            envelopes,
            all_segments_are_envelopes,
        } = analyze_windows_launchers(
            "pwsh -Command Remove-Item; Write-Output safe",
            ShellDialect::PowerShell,
            4096,
        )
        else {
            panic!("expected one launcher envelope in a mixed command");
        };
        assert_eq!(envelopes.len(), 1);
        assert!(!all_segments_are_envelopes);
        assert_eq!(
            analyze_windows_launchers("Write-Output safe", ShellDialect::PowerShell, 4096),
            LauncherAnalysis::NotApplicable
        );
    }

    #[test]
    fn launcher_discovery_preserves_unknown_dialect_unverified_precedence() {
        let LauncherAnalysis::ApplicableButUnverified(diagnostic) =
            analyze_windows_launchers("call %DCG_DYNAMIC%", ShellDialect::Unknown, 4096)
        else {
            panic!("an unverified candidate must beat another dialect's interpretation");
        };

        assert_eq!(diagnostic.origin, AnalyzerOrigin::WindowsLauncher);
        assert_eq!(
            diagnostic.reason,
            "embedded Cmd launcher command contains runtime expansion that dcg cannot statically verify"
        );
        let span = diagnostic.source_span.expect("candidate span");
        assert_eq!(&"call %DCG_DYNAMIC%"[span], "call %DCG_DYNAMIC%");
    }

    #[test]
    fn encoded_payload_owns_decoded_source_and_starts_a_new_coordinate_root() {
        let encoded = "UgBlAG0AbwB2AGUALQBJAHQAZQBtACAAdAByAGUAZQA=";
        let command = format!("powershell.exe -EncodedCommand {encoded}");
        let LauncherAnalysis::Verified { envelopes, .. } =
            analyze_windows_launchers(&command, ShellDialect::PowerShell, 4096)
        else {
            panic!("expected encoded launcher envelope");
        };

        assert_eq!(envelopes.len(), 1);
        assert_eq!(envelopes[0].source, "Remove-Item tree");
        assert!(matches!(envelopes[0].source, Cow::Owned(_)));
        assert_eq!(
            envelopes[0].nested_source_origin,
            0.."Remove-Item tree".len()
        );
        assert_eq!(&command[envelopes[0].origin.clone()], command);
    }

    #[test]
    fn exact_cmd_echo_suppressed_tail_can_borrow_and_multibyte_origin_is_valid() {
        let command = "écho safe & @rd /s tree";
        let LauncherAnalysis::Verified { envelopes, .. } =
            analyze_windows_launchers(command, ShellDialect::Cmd, 4096)
        else {
            panic!("expected the echo-suppressed command envelope");
        };

        assert_eq!(envelopes.len(), 1);
        assert!(matches!(envelopes[0].source, Cow::Borrowed("rd /s tree")));
        assert_eq!(&command[envelopes[0].origin.clone()], "@rd /s tree");
        assert!(command.is_char_boundary(envelopes[0].origin.start));
        assert!(command.is_char_boundary(envelopes[0].origin.end));
    }

    #[test]
    fn malformed_encoded_payload_and_payload_bounds_are_unverified() {
        for command in [
            "powershell -EncodedCommand !!!",
            "powershell -EncodedCommand QQ==",
            "powershell -EncodedCommand ANg=",
            "pwsh -Command 12345",
        ] {
            let limit = if command.ends_with("12345") { 4 } else { 4096 };
            let LauncherAnalysis::ApplicableButUnverified(diagnostic) =
                analyze_windows_launchers(command, ShellDialect::PowerShell, limit)
            else {
                panic!("must fail closed for {command:?}");
            };
            assert_eq!(diagnostic.origin, AnalyzerOrigin::WindowsLauncher);
            assert!(!diagnostic.reason.is_empty());
            assert!(diagnostic.source_span.is_some());
        }
    }
}
