//! Characterization tests for MongoDB/mongosh argument and `load()` grammar.

#[cfg(test)]
mod tests {
    type Analysis = (Vec<String>, Vec<String>, bool, bool);

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn analyze(values: &[&str]) -> Analysis {
        let args = args(values);
        let (code_values, file_values, reads_stdin, unverified) =
            crate::evaluator::characterize_mongo_cli_args(&args);
        (
            code_values.into_iter().map(str::to_owned).collect(),
            file_values.into_iter().map(str::to_owned).collect(),
            reads_stdin,
            unverified,
        )
    }

    fn scan(payload: &str) -> Result<Vec<(String, bool)>, String> {
        crate::evaluator::characterize_mongo_nested_references(payload)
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
