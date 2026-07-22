//! Static analysis for PowerShell, pwsh, and cmd launcher envelopes.

use crate::packs::AnalyzeArgs;
use std::borrow::Cow;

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
        let command = r#"& 'C:\Windows\System32\pwsh.exe' -Command Remove-Item; cmd.exe /c rd /s tree"#;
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
            assert_eq!(&command[envelope.origin.clone()], command.get(envelope.origin.clone()).unwrap());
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
        let LauncherAnalysis::ApplicableButUnverified(diagnostic) = analyze_windows_launchers(
            "call %DCG_DYNAMIC%",
            ShellDialect::Unknown,
            4096,
        ) else {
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
        assert_eq!(envelopes[0].nested_source_origin, 0.."Remove-Item tree".len());
        assert_eq!(&command[envelopes[0].origin.clone()], command);
    }

    #[test]
    fn exact_cmd_echo_suppressed_tail_can_borrow_and_multibyte_origin_is_valid() {
        let command = "écho safe; @rd /s tree";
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
