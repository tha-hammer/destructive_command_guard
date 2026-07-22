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

    const NO_VALUE: &[&str] = &[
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
    if NO_VALUE.contains(&name.as_str()) {
        return PowerShellHostOption::NoValue;
    }

    const VALUE: &[&str] = &[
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
    if VALUE.contains(&name.as_str()) {
        return PowerShellHostOption::Value;
    }

    let mut matches = NO_VALUE
        .iter()
        .map(|candidate| (*candidate, PowerShellHostOption::NoValue))
        .chain(
            VALUE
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
                    let Some(words) = args.get(index + 1..) else {
                        return HostArgsAnalysis::ApplicableButUnverified(Cow::Borrowed(
                            "PowerShell -Command has no statically inspectable payload",
                        ));
                    };
                    if words.is_empty() {
                        return HostArgsAnalysis::ApplicableButUnverified(Cow::Borrowed(
                            "PowerShell -Command has no statically inspectable payload",
                        ));
                    }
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
                let Some(words) = args.get(index + 1..) else {
                    return HostArgsAnalysis::ApplicableButUnverified(Cow::Owned(format!(
                        "cmd {option} has no statically inspectable payload"
                    )));
                };
                if words.is_empty() {
                    return HostArgsAnalysis::ApplicableButUnverified(Cow::Owned(format!(
                        "cmd {option} has no statically inspectable payload"
                    )));
                }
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
    use super::{CmdHostAnalyzer, HostArgsAnalysis, HostPayload, PowerShellHostAnalyzer};
    use crate::packs::AnalyzeArgs;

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
}
