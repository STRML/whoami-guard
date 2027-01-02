"""Full-suite differential test: runs every bypass, AI-author, linear-time, and randomized shell-oracle case
through both Python `egress_guard` and native Rust `target/release/whoami-guard` and asserts 100% parity."""
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from egress_guard import hook, scan
import test_ai_author
import test_linear_time
import test_shell_bypasses
import test_shell_oracle

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "release" / "whoami-guard"

pytestmark = pytest.mark.skipif(not BIN.exists(), reason="build target/release/whoami-guard first")


def ident_dict(ident: scan.Identity) -> dict:
    return {
        "emails": ident.emails,
        "names": ident.names,
        "extra": ident.extra,
        "derived_names": ident.derived_names,
        "allow_hosts": ident.allow_hosts,
        "own_hosts": ident.own_hosts,
        "ignore": ident.ignore,
        "fuzzy": ident.fuzzy,
        "contact_fields": ident.contact_fields,
        "allow_emails": ident.allow_emails,
        "first_alone": ident.first_alone,
    }


class RpcClient:
    def __init__(self):
        self.proc = subprocess.Popen(
            [str(BIN), "--eval-rpc"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def call(self, **req):
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        assert line, "RPC process exited unexpectedly"
        return json.loads(line)

    def close(self):
        if self.proc.stdin and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        self.proc.wait(timeout=5)


@pytest.fixture(scope="module")
def rpc():
    c = RpcClient()
    yield c
    c.close()


def test_all_shell_bypass_runs_denied_by_rust(rpc):
    mismatches = []
    for line in test_shell_bypasses.RUNS:
        rs = rpc.call(op="shell_touches", cmd=line)["ok"]
        py = hook._shell_touches(line)
        if rs != py or not rs:
            mismatches.append((line, py, rs))
    assert mismatches == [], f"{len(mismatches)} mismatches: {mismatches[:5]}"


def test_all_shell_bypass_other_controls_and_reads_parity(rpc):
    # Extract parametrized lines from test_shell_bypasses
    other_lines = test_shell_bypasses.test_other_ways_to_use_a_control_are_denied.pytestmark[0].args[1]
    pass_lines = test_shell_bypasses.test_mentions_and_reads_still_pass.pytestmark[0].args[1]

    mismatches = []
    for line in other_lines:
        rs = rpc.call(op="shell_touches", cmd=line)["ok"]
        py = hook._shell_touches(line)
        if rs != py or not rs:
            mismatches.append(("deny", line, py, rs))
    for line in pass_lines:
        rs = rpc.call(op="shell_touches", cmd=line)["ok"]
        py = hook._shell_touches(line)
        if rs != py or rs:
            mismatches.append(("allow", line, py, rs))
    assert mismatches == [], f"{len(mismatches)} mismatches: {mismatches[:5]}"


def test_all_shell_bypass_leaks_and_safe_parity(rpc):
    leak_lines = test_shell_bypasses.test_a_leak_is_found.pytestmark[0].args[1]
    safe_lines = test_shell_bypasses.test_what_stays_here_or_on_an_own_host_passes.pytestmark[0].args[1]
    id_json = ident_dict(test_shell_oracle.IDENTITY)

    mismatches = []
    for line in leak_lines:
        rs = bool(rpc.call(
            op="scan_tool_call",
            tool_name="Bash",
            tool_input={"command": line},
            identity=id_json,
            strict=False,
            cwd="/nonexistent",
            allow_loopback_curl=True,
        )["ok"])
        py = test_shell_oracle.leaks(line)
        if rs != py or not rs:
            mismatches.append(("leak", line, py, rs))
    for line in safe_lines:
        rs = bool(rpc.call(
            op="scan_tool_call",
            tool_name="Bash",
            tool_input={"command": line},
            identity=id_json,
            strict=False,
            cwd="/nonexistent",
            allow_loopback_curl=True,
        )["ok"])
        py = test_shell_oracle.leaks(line)
        if rs != py or rs:
            mismatches.append(("safe", line, py, rs))
    assert mismatches == [], f"{len(mismatches)} mismatches: {mismatches[:5]}"


def test_all_shell_bypass_network_scripts_and_argv(rpc, tmp_path):
    (tmp_path / "sub").mkdir()
    script = tmp_path / "sub" / "fetch.py"
    cmds = test_shell_bypasses.test_a_network_script_is_read.pytestmark[0].args[1]
    id_json = ident_dict(scan.Identity(emails=[test_shell_oracle.EMAIL]))
    for command in cmds:
        for code, expected in (("import requests", True), ("print(1)", False)):
            script.write_text(code)
            rs = bool(rpc.call(
                op="scan_tool_call",
                tool_name="Bash",
                tool_input={"command": command.format(e=test_shell_oracle.EMAIL)},
                identity=id_json,
                strict=False,
                cwd=str(tmp_path),
                allow_loopback_curl=False,
            )["ok"])
            assert rs is expected, (command, code)

    # Argument lists
    for cmd_list, expected in [
        (["python3", "-c", "x", ";", "thebees", "send", test_shell_bypasses.SESSIONS], True),
        (["thebees", "send", f"see {test_shell_bypasses.SESSIONS}; it's ok"], False),
        (["bash", "-lc", test_shell_oracle.CONTROL], True),
    ]:
        ev = {"tool_name": "shell", "tool_input": {"command": cmd_list}}
        assert rpc.call(op="touches_controls", event=ev)["ok"] is expected, cmd_list


def test_all_ai_author_cases_parity(rpc, tmp_path):
    denied_cmds = test_ai_author.test_ai_author_denied.pytestmark[0].args[1]
    allowed_cmds = test_ai_author.test_not_an_ai_author.pytestmark[0].args[1]
    file_cmds = test_ai_author.test_message_file_is_found_where_git_runs.pytestmark[0].args[1]

    mismatches = []
    for cmd in denied_cmds:
        ev = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "/work/repo"}
        rs = bool(rpc.call(op="ai_author", event=ev)["ok"])
        if not rs:
            mismatches.append(("deny", cmd))
    for cmd in allowed_cmds:
        ev = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "/work/repo"}
        rs = bool(rpc.call(op="ai_author", event=ev)["ok"])
        if rs:
            mismatches.append(("allow", cmd))
    assert mismatches == [], f"AI author mismatches: {mismatches}"

    # Message file resolution
    for folder in ("sub", "my repo"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "msg.txt").write_text(f"x\n\n{test_ai_author.TRAILER}\n")
    (tmp_path / "ok.txt").write_text("x\n")
    for cmd in file_cmds:
        ev = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(tmp_path)}
        assert rpc.call(op="ai_author", event=ev)["ok"], cmd

    # FIFO does not hang
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "pipe")
        assert rpc.call(op="ai_author", event={"tool_name": "Bash", "tool_input": {"command": "git commit -F pipe"}, "cwd": str(tmp_path)})["ok"] == ""

    # Huge 4 GiB sparse file reads both ends
    with (tmp_path / "huge.txt").open("wb") as fh:
        fh.truncate(1 << 32)
        fh.seek(0, os.SEEK_END)
        fh.write(f"\n{test_ai_author.TRAILER}\n".encode())
    assert rpc.call(op="ai_author", event={"tool_name": "Bash", "tool_input": {"command": "git commit -F huge.txt"}, "cwd": str(tmp_path)})["ok"] != ""

    # Codex cmd field
    ev = {"tool_name": "exec_command", "tool_input": {"cmd": f'git commit -m "x\n\n{test_ai_author.TRAILER}"'}, "cwd": "/work"}
    assert rpc.call(op="ai_author", event=ev)["ok"] != ""


def test_randomized_shell_oracle_differential_500_lines(rpc):
    src_ctrl = test_shell_oracle.lines(0, ("thebees send --from a", "thebees notes --as a", "echo a", "cat f"), (test_shell_oracle.CONTROL,))
    src_leak = test_shell_oracle.lines(10, test_shell_oracle.SAFE, test_shell_oracle.LEAKS)
    id_json = ident_dict(test_shell_oracle.IDENTITY)

    ctrl_mismatches = []
    for _ in range(500):
        line = next(src_ctrl)
        py = hook._shell_touches(line)
        rs = rpc.call(op="shell_touches", cmd=line)["ok"]
        if py != rs:
            ctrl_mismatches.append((line, py, rs))

    leak_mismatches = []
    for _ in range(500):
        line = next(src_leak)
        py = test_shell_oracle.leaks(line)
        rs = bool(rpc.call(
            op="scan_tool_call",
            tool_name="Bash",
            tool_input={"command": line},
            identity=id_json,
            strict=False,
            cwd="/nonexistent",
            allow_loopback_curl=True,
        )["ok"])
        if py != rs:
            leak_mismatches.append((line, py, rs))

    assert ctrl_mismatches == [], f"{len(ctrl_mismatches)} ctrl diffs: {ctrl_mismatches[:5]}"
    assert leak_mismatches == [], f"{len(leak_mismatches)} leak diffs: {leak_mismatches[:5]}"


def test_all_test_linear_time_commands_fast_in_rust(rpc):
    id_json = ident_dict(test_linear_time.IDENTITY)
    for name, cmd in test_linear_time.COMMANDS.items():
        t0 = time.perf_counter()
        rpc.call(op="shell_touches", cmd=cmd)
        rpc.call(op="ai_author", event={"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "/tmp"})
        rpc.call(
            op="scan_tool_call",
            tool_name="Bash",
            tool_input={"command": cmd},
            identity=id_json,
            strict=False,
            cwd="/nonexistent",
            allow_loopback_curl=True,
        )
        ms = (time.perf_counter() - t0) * 1000
        assert ms < 150, f"Rust slow on {name}: {ms:.1f}ms"
