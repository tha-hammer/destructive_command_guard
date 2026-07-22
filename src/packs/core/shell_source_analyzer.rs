//! Static analysis for POSIX inline launchers and executable shell sources.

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
}
