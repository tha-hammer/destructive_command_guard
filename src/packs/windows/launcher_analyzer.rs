//! Static analysis for PowerShell, pwsh, and cmd launcher envelopes.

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
