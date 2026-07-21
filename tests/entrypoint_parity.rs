//! Cross-entrypoint parity: the hook path and the batch path
//! (`dcg hook --batch`) must agree on the post-policy/confidence decision for
//! the same command + config (Phase 1, Behavior 2, Deliverable 3a).
//!
//! Parity is defined (Decision #3) as agreement on the decision AND the
//! effective mode *after* config-policy resolution and confidence — the
//! definition that actually exercises the features being unified. Before this
//! behavior, batch reported the raw pre-policy decision, so a command a policy
//! rule downgrades Deny -> Warn was reported "deny" by batch while the hook
//! allowed it (warn). Routing batch through the shared handler closes the gap.

use std::io::Write;
use std::process::{Command, Stdio};

/// Path to the dcg binary (built in debug mode for tests).
fn dcg_binary() -> std::path::PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop(); // remove test binary name
    path.pop(); // remove deps/
    path.push(format!("dcg{}", std::env::consts::EXE_SUFFIX));
    path
}

/// Build an isolated config home containing `config.toml`, returning the
/// tempdir (kept alive by the caller) plus HOME and XDG_CONFIG_HOME paths.
fn isolated_config(
    config_toml: &str,
) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let xdg = temp.path().join("xdg");
    std::fs::create_dir_all(home.join(".config/dcg")).unwrap();
    std::fs::create_dir_all(xdg.join("dcg")).unwrap();
    // Config discovery honours XDG_CONFIG_HOME/dcg/config.toml.
    std::fs::write(xdg.join("dcg/config.toml"), config_toml).unwrap();
    (temp, home, xdg)
}

fn base_command(home: &std::path::Path, xdg: &std::path::Path) -> Command {
    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", xdg)
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("DCG_PACKS", "core.git,core.filesystem")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn run(mut cmd: Command, input: &str) -> std::process::Output {
    let mut child = cmd.spawn().expect("spawn dcg");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait dcg")
}

/// Whether the hook wire output on stdout represents a hard deny (as opposed to
/// an allow / warn "ask"). Claude-compatible denials carry
/// `"permissionDecision":"deny"`.
fn hook_denied(stdout: &str) -> bool {
    stdout.contains("\"permissionDecision\":\"deny\"")
}

/// Whether the batch JSONL output represents a deny.
fn batch_denied(stdout: &str) -> bool {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .any(|v| v.get("decision").and_then(|d| d.as_str()) == Some("deny"))
}

#[test]
fn hook_and_batch_agree_on_policy_downgraded_command() {
    // A per-rule override loosens even a Critical rule to Warn (the override is
    // consulted before the Critical guard). The command is denied by default but
    // the policy downgrades it to Warn, so the hook allows it (warn) — batch must
    // agree instead of reporting a raw "deny".
    let config = "[policy.rules]\n\"core.git:reset-hard\" = \"warn\"\n";
    let (_temp, home, xdg) = isolated_config(config);

    let payload = "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\
                   \"tool_input\":{\"command\":\"git reset --hard\"}}";

    let hook_out = run(base_command(&home, &xdg), payload);
    let batch_out = run(
        {
            let mut c = base_command(&home, &xdg);
            c.args(["hook", "--batch"]);
            c
        },
        payload,
    );

    let hook_stdout = String::from_utf8_lossy(&hook_out.stdout);
    let batch_stdout = String::from_utf8_lossy(&batch_out.stdout);

    let hook_is_deny = hook_denied(&hook_stdout);
    let batch_is_deny = batch_denied(&batch_stdout);

    assert!(
        !hook_is_deny,
        "sanity: the warn override should stop the hook from hard-denying.\nhook stdout: {hook_stdout}"
    );
    assert_eq!(
        hook_is_deny, batch_is_deny,
        "hook and batch must agree on the post-policy decision.\n\
         hook stdout: {hook_stdout}\nbatch stdout: {batch_stdout}"
    );
}
