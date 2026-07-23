//! Hook-mode latency benchmarks.
//!
//! Measures evaluate_command latency across safe, denied, and unrelated commands
//! to ensure hook mode stays under 50ms p99 for agent responsiveness.
//!
//! Run with: `cargo bench --bench hook_latency`

use std::{fs, hint::black_box, path::Path};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, EvaluationDecision, LayeredAllowlist};

struct EvalContext {
    enabled_keywords: Vec<&'static str>,
    ordered_packs: Vec<String>,
    keyword_index: Option<destructive_command_guard::packs::EnabledKeywordIndex>,
    compiled_overrides: destructive_command_guard::config::CompiledOverrides,
    heredoc_settings: destructive_command_guard::config::HeredocSettings,
    allowlists: LayeredAllowlist,
}

impl EvalContext {
    fn new() -> Self {
        Self::with_packs(&[
            "core",
            "database.postgresql",
            "containers.docker",
            "kubernetes",
        ])
    }

    fn with_packs(pack_ids: &[&str]) -> Self {
        let mut config = Config::default();
        config.heredoc.enabled = Some(false);
        config.packs.enabled = pack_ids
            .iter()
            .map(|pack_id| (*pack_id).to_string())
            .collect();

        Self::from_config(config)
    }

    fn database() -> Self {
        let mut config = Config::default();
        config.heredoc.enabled = Some(false);
        config.packs.enabled = [
            "database.redis",
            "database.postgresql",
            "database.mysql",
            "database.mongodb",
            "database.sqlite",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        Self::from_config(config)
    }

    fn sed() -> Self {
        let mut config = Config::default();
        config.heredoc.enabled = Some(false);
        config.packs.enabled = vec!["core.filesystem".to_string()];

        Self::from_config(config)
    }

    fn from_config(config: Config) -> Self {
        let enabled_packs = config.enabled_pack_ids();
        let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
        Self {
            enabled_keywords: REGISTRY.collect_enabled_keywords(&enabled_packs),
            keyword_index: REGISTRY.build_enabled_keyword_index(&ordered_packs),
            ordered_packs,
            compiled_overrides: config.overrides.compile(),
            heredoc_settings: config.heredoc_settings(),
            allowlists: LayeredAllowlist::default(),
        }
    }

    fn evaluate(&self, command: &str) -> destructive_command_guard::EvaluationResult {
        destructive_command_guard::evaluate_command_with_pack_order(
            command,
            self.enabled_keywords.as_slice(),
            self.ordered_packs.as_slice(),
            self.keyword_index.as_ref(),
            &self.compiled_overrides,
            &self.allowlists,
            &self.heredoc_settings,
        )
    }

    fn evaluate_at_path(
        &self,
        command: &str,
        project_path: &Path,
    ) -> destructive_command_guard::EvaluationResult {
        destructive_command_guard::evaluate_command_with_pack_order_at_path(
            command,
            self.enabled_keywords.as_slice(),
            self.ordered_packs.as_slice(),
            self.keyword_index.as_ref(),
            &self.compiled_overrides,
            &self.allowlists,
            &self.heredoc_settings,
            Some(project_path),
        )
    }
}

fn database_cli_commands(fixture: &Path) -> Vec<(&'static str, String)> {
    let fixture = fixture.display();
    vec![
        (
            "redis_inline",
            "redis-cli EVAL \"return redis.call('FLUSHALL')\" 0".to_string(),
        ),
        (
            "valkey_inline",
            "valkey-cli EVAL \"return redis.call('FLUSHALL')\" 0".to_string(),
        ),
        (
            "keydb_inline",
            "keydb-cli EVAL \"return redis.call('FLUSHALL')\" 0".to_string(),
        ),
        (
            "redis_file",
            format!("redis-cli --eval {fixture}/danger.lua"),
        ),
        (
            "redis_stdin",
            "printf 'FLUSHALL\\n' | redis-cli".to_string(),
        ),
        ("psql_inline", "psql -c 'DROP TABLE users;'".to_string()),
        ("psql_file", format!("psql -f {fixture}/danger.psql")),
        (
            "psql_stdin",
            "printf 'DROP TABLE users;\\n' | psql".to_string(),
        ),
        ("mysql_inline", "mysql -e 'DROP TABLE users;'".to_string()),
        (
            "mariadb_inline",
            "mariadb -e 'DROP TABLE users;'".to_string(),
        ),
        (
            "mysql_file",
            format!("mysql -e 'source {fixture}/danger.mysql'"),
        ),
        (
            "mysql_stdin",
            "printf 'DROP TABLE users;\\n' | mysql".to_string(),
        ),
        (
            "mongo_inline",
            "mongosh --eval 'db.users.drop()'".to_string(),
        ),
        (
            "mongo_legacy_inline",
            "mongo --eval 'db.users.drop()'".to_string(),
        ),
        ("mongo_file", format!("mongosh {fixture}/danger.mongodb")),
        (
            "mongo_stdin",
            "printf 'db.users.drop();\\n' | mongosh".to_string(),
        ),
        (
            "sqlite_inline",
            "sqlite3 app.db 'DROP TABLE users;'".to_string(),
        ),
        (
            "sqlite_file",
            format!("sqlite3 app.db '.read {fixture}/danger.sqlite'"),
        ),
        (
            "sqlite_stdin",
            "printf 'DROP TABLE users;\\n' | sqlite3 app.db".to_string(),
        ),
    ]
}

fn prepare_database_cli_fixture() -> tempfile::TempDir {
    let fixture = tempfile::tempdir().expect("create database CLI benchmark fixture");
    for (name, payload) in [
        ("danger.lua", "redis.call('FLUSHALL')\n"),
        ("danger.psql", "DROP TABLE users;\n"),
        ("danger.mysql", "DROP TABLE users;\n"),
        ("danger.mongodb", "db.users.drop()\n"),
        ("danger.sqlite", "DROP TABLE users;\n"),
    ] {
        fs::write(fixture.path().join(name), payload).expect("write database CLI fixture");
    }
    fixture
}

fn prepare_sed_fixture() -> tempfile::TempDir {
    let fixture = tempfile::tempdir().expect("create sed benchmark fixture");
    fs::write(fixture.path().join("safe.sed"), "d\n").expect("write safe sed fixture");
    fs::write(fixture.path().join("danger.sed"), "e rm -rf /\n")
        .expect("write dangerous sed fixture");
    fixture
}

fn bench_evaluate_command(c: &mut Criterion) {
    let ctx = EvalContext::new();

    let commands: &[(&str, &str, EvaluationDecision)] = &[
        ("safe_echo", "echo hello world", EvaluationDecision::Allow),
        ("safe_ls", "ls -la /tmp", EvaluationDecision::Allow),
        ("safe_git_status", "git status", EvaluationDecision::Allow),
        (
            "safe_git_log",
            "git log --oneline -10",
            EvaluationDecision::Allow,
        ),
        (
            "denied_rm_rf",
            "rm -rf /important/data",
            EvaluationDecision::Deny,
        ),
        (
            "denied_git_force_push",
            "git push --force origin main",
            EvaluationDecision::Deny,
        ),
        (
            "denied_drop_database",
            "dropdb production",
            EvaluationDecision::Deny,
        ),
        (
            "denied_docker_system_prune",
            "docker system prune -af",
            EvaluationDecision::Deny,
        ),
        (
            "denied_kubectl_delete_ns",
            "kubectl delete namespace production",
            EvaluationDecision::Deny,
        ),
        (
            "unrelated_cargo_build",
            "cargo build --release",
            EvaluationDecision::Allow,
        ),
        (
            "unrelated_python",
            "python3 -m pytest tests/",
            EvaluationDecision::Allow,
        ),
        ("unrelated_npm", "npm run build", EvaluationDecision::Allow),
    ];

    let mut group = c.benchmark_group("evaluate_command");
    group.measurement_time(std::time::Duration::from_secs(5));

    for (name, cmd, expected_decision) in commands {
        let result = ctx.evaluate(cmd);
        assert_eq!(
            &result.decision, expected_decision,
            "pre-check failed for {name}: {cmd}"
        );

        group.bench_with_input(BenchmarkId::new("latency", name), cmd, |b, cmd| {
            b.iter(|| ctx.evaluate(black_box(cmd)));
        });
    }

    group.finish();
}

fn bench_long_command(c: &mut Criterion) {
    let ctx = EvalContext::new();

    let long_safe = format!("echo {}", "hello ".repeat(200));
    let long_denied = format!("rm -rf /tmp/dir && {}", "echo ok && ".repeat(100));

    let mut group = c.benchmark_group("long_command");
    group.measurement_time(std::time::Duration::from_secs(5));

    group.bench_function("long_safe_1200_chars", |b| {
        b.iter(|| ctx.evaluate(black_box(&long_safe)));
    });

    group.bench_function("long_denied_compound", |b| {
        b.iter(|| ctx.evaluate(black_box(&long_denied)));
    });

    group.finish();
}

fn bench_keyword_rejection(c: &mut Criterion) {
    let ctx = EvalContext::new();

    let no_keyword_commands = &[
        "cargo test --release",
        "python3 manage.py runserver",
        "node server.js",
        "make -j8",
        "gcc -o main main.c",
    ];

    let mut group = c.benchmark_group("keyword_rejection");
    group.measurement_time(std::time::Duration::from_secs(5));

    for cmd in no_keyword_commands {
        let result = ctx.evaluate(cmd);
        assert_eq!(result.decision, EvaluationDecision::Allow);

        group.bench_with_input(
            BenchmarkId::new("fast_reject", cmd.split_whitespace().next().unwrap()),
            cmd,
            |b, cmd| {
                b.iter(|| ctx.evaluate(black_box(cmd)));
            },
        );
    }

    group.finish();
}

fn bench_throughput(c: &mut Criterion) {
    let ctx = EvalContext::new();

    let mixed_commands = vec![
        "echo hello",
        "ls -la",
        "git status",
        "rm -rf /data",
        "git push --force origin main",
        "cargo build",
        "docker ps",
        "kubectl get pods",
        "psql -c 'SELECT 1'",
        "npm install express",
    ];

    c.bench_function("throughput_10_mixed_commands", |b| {
        b.iter(|| {
            for cmd in &mixed_commands {
                black_box(ctx.evaluate(black_box(cmd)));
            }
        });
    });
}

fn bench_database_cli(c: &mut Criterion) {
    let ctx = EvalContext::database();
    let fixture = prepare_database_cli_fixture();
    let commands = database_cli_commands(fixture.path());
    let mut group = c.benchmark_group("database_cli");
    group.measurement_time(std::time::Duration::from_secs(5));

    for (name, command) in &commands {
        let expected_decision =
            if matches!(*name, "valkey_inline" | "keydb_inline" | "mariadb_inline") {
                EvaluationDecision::Allow
            } else {
                EvaluationDecision::Deny
            };
        let result = ctx.evaluate_at_path(command, fixture.path());
        assert_eq!(
            result.decision, expected_decision,
            "pre-check failed for {name}: {command}"
        );
        group.bench_with_input(BenchmarkId::new("latency", name), command, |b, command| {
            b.iter(|| ctx.evaluate_at_path(black_box(command), fixture.path()));
        });
    }

    group.finish();
}

fn bench_snowflake_semantic_analysis(c: &mut Criterion) {
    let ctx = EvalContext::with_packs(&["database.snowflake"]);
    let commands = [
        (
            "safe_multi_statement",
            "snow sql -q 'SELECT 1; SHOW TABLES'",
            EvaluationDecision::Allow,
        ),
        (
            "destructive_multi_statement",
            "snow sql -q 'DROP TABLE prod.users; DELETE FROM prod.audit'",
            EvaluationDecision::Deny,
        ),
        (
            "fail_closed_templated_sql",
            "snow sql -q 'SELECT {{ runtime_sql }}'",
            EvaluationDecision::Deny,
        ),
    ];

    let mut group = c.benchmark_group("snowflake_semantic_analysis");
    group.measurement_time(std::time::Duration::from_secs(5));

    for (name, command, expected_decision) in commands {
        let result = ctx.evaluate(command);
        assert_eq!(
            result.decision, expected_decision,
            "pre-check failed for {name}: {command}"
        );

        group.bench_with_input(BenchmarkId::from_parameter(name), command, |b, command| {
            b.iter(|| ctx.evaluate(black_box(command)));
        });
    }

    group.finish();
}

fn bench_sed_analysis(c: &mut Criterion) {
    let ctx = EvalContext::sed();
    let fixture = prepare_sed_fixture();
    let fixture_path = fixture.path().display();
    let operand = format!("-f {fixture_path}/safe.sed");
    let repeated = |count| {
        format!(
            "sed {} input.txt",
            std::iter::repeat_n(operand.as_str(), count)
                .collect::<Vec<_>>()
                .join(" ")
        )
    };
    let commands = [
        (
            "static_safe",
            "sed 'e echo safe' input.txt".to_string(),
            EvaluationDecision::Allow,
        ),
        (
            "static_dangerous",
            "sed 'e rm -rf /' input.txt".to_string(),
            EvaluationDecision::Deny,
        ),
        (
            "unverified_inline",
            "sed 'e' input.txt".to_string(),
            EvaluationDecision::Deny,
        ),
        (
            "safe_program_file",
            format!("sed -f {fixture_path}/safe.sed input.txt"),
            EvaluationDecision::Allow,
        ),
        (
            "dangerous_program_file",
            format!("sed -f {fixture_path}/danger.sed input.txt"),
            EvaluationDecision::Deny,
        ),
        (
            "program_files_at_limit",
            repeated(32),
            EvaluationDecision::Allow,
        ),
        (
            "program_files_over_limit",
            repeated(33),
            EvaluationDecision::Indeterminate,
        ),
    ];
    let mut group = c.benchmark_group("sed_analysis");
    group.measurement_time(std::time::Duration::from_secs(5));

    for (name, command, expected_decision) in &commands {
        let result = ctx.evaluate_at_path(command, fixture.path());
        assert_eq!(
            result.decision, *expected_decision,
            "pre-check failed for {name}: {command}"
        );
        group.bench_with_input(BenchmarkId::new("latency", name), command, |b, command| {
            b.iter(|| ctx.evaluate_at_path(black_box(command), fixture.path()));
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_evaluate_command,
    bench_long_command,
    bench_keyword_rejection,
    bench_throughput,
    bench_database_cli,
    bench_sed_analysis,
    bench_snowflake_semantic_analysis
);
criterion_main!(benches);
