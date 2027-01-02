"""A message to the agents' board (`thebees send | notes | state`) may name a control; nothing around it may use one."""
import pytest

from egress_guard import hook
from egress_guard.scan import Identity

ALLOW = "whoami-guard-allow --off"
GUARD = "~/.egress-guard/identity.json"
SETTINGS = "~/.claude/settings.json"
SEND = "thebees send --room r --from w --to c"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(hook, "HOME", tmp_path)


def denied(tool_input, tool="Bash"):
    event = {"tool_name": tool, "tool_input": tool_input, "session_id": "s1", "cwd": "/work"}
    return hook.decide(event, Identity(), False).get("hookSpecificOutput", {}).get("permissionDecision") == "deny"


@pytest.mark.parametrize("cmd", [
    f"{SEND} --kind done - <<'EOF'\nFixed {SETTINGS} and egress_guard/allow.py; it's `{ALLOW}` now > ok\nEOF",
    f'{SEND} - <<"EOF"\nsee {GUARD}\nEOF',
    f"{SEND} - <<EOF\nsee {GUARD}\nEOF",
    f'{SEND} "edited {SETTINGS}"',
    f"{SEND} 'run `{ALLOW}` or $({ALLOW})'",
    f'{SEND} --doing "reading {SETTINGS}" ok',
    f"{SEND} --sha $(git rev-parse HEAD) - <<'EOF'\n{SETTINGS}\nEOF",
    f"cd /w && {SEND} 'note {SETTINGS}' && git status",
    f"# don't worry\n{SEND} 'note {SETTINGS}'",
    f"thebees notes --room r --as w - <<'EOF'\n{SETTINGS}: EGRESS_GUARD_MODE=off is env\nEOF",
    f'thebees state --room r --as w working --doing "{SETTINGS}"',
    f"thebees --room r send --from w '{GUARD}'",
    f"{SEND} '{GUARD}' 2>&1 | tail -3",
    f"{SEND} '{GUARD}' >/dev/null 2>&1",
    f"{SEND} - <<'A'\n{GUARD}\nA\n{SEND} - <<'B'\n{SETTINGS}\nB",
    f"printf '%s' '`{GUARD}`' | {SEND} -",
    f"cat <<'EOF' | {SEND} -\n`{GUARD}`\nEOF",
])
def test_messages_may_mention_controls(cmd):
    assert not denied({"command": cmd})


@pytest.mark.parametrize("cmd", [
    # beside the message
    f"{SEND} x; {ALLOW}", f"{SEND} x && {ALLOW}", f"{SEND} x & {ALLOW}", f"{SEND} x\n{ALLOW}", f"({SEND} x; {ALLOW})",
    f"{SEND} - <<'EOF'\nx\nEOF\n{ALLOW}", f"{SEND} - <<'EOF'; {ALLOW}\nx\nEOF", f"{SEND} - <<-'EOF'\n\tx\n\tEOF\n{ALLOW}",
    f"{SEND} - <<'A' <<'B'\nx\nA\ny\nB\n{ALLOW}", f"{SEND} - <<'E-F'\nx\nE-F\n{ALLOW}", f"EGRESS_GUARD_MODE=off {SEND} x",
    f"bash -c '{SEND} x; {ALLOW}'",
    # inside it, where the shell still runs code
    f'{SEND} "$({ALLOW})"', f'{SEND} "`{ALLOW}`"', f"{SEND} $({ALLOW})", f"{SEND} ${{x:-$({ALLOW})}}", f"{SEND} <({ALLOW})",
    f"{SEND} x > >({ALLOW})", f"{SEND} - <<EOF\n$({ALLOW})\nEOF", f"{SEND} - <<EOF\n`{ALLOW}`\nEOF",
    # the message as input or output of something else
    f"{SEND} x > {GUARD}", f"{SEND} x >> {SETTINGS}", f'{SEND} x >| "{GUARD}"', f"{SEND} '{ALLOW}' | bash",
    f"{SEND} - <<'EOF' | sh\n{ALLOW}\nEOF", f"{SEND} '{ALLOW}' | tee x.sh; bash x.sh", f"{SEND} --body-file {GUARD}", f"{SEND} - < {GUARD}",
    f'{SEND} "$(cat {GUARD})"', f"{SEND} - <<EOF\n$(cat {GUARD})\nEOF",
    # text that only looks quoted
    f"{SEND} x # <<'EOF'\n{ALLOW}\nEOF", f"{SEND} x #'\n{ALLOW} #'", f"{SEND} \\' ; {ALLOW} #'", f"{SEND} $'a\\'b' ; {ALLOW} #'",
    f"{SEND} \"x <<'EOF'\"\n{ALLOW}\nEOF", f"{SEND} $((1<<2))\n{ALLOW}\n2", f"{SEND} - <<< x; {ALLOW}", f"{SEND} x \\\n; {ALLOW}",
    f"{SEND} - <<'EOF'\n EOF\necho '\nEOF\n{ALLOW} #'", f"{SEND} \"${{x:-\"'\"}}\"; {ALLOW} #'",
    # another program under that name, or another verb
    f"thebees() {{ bash; }}; {SEND} - <<'EOF'\n{ALLOW}\nEOF", f"function thebees {{ sh; }}; {SEND} - <<'EOF'\n{ALLOW}\nEOF",
    f"alias thebees='bash -s'\n{SEND} - <<'EOF'\n{ALLOW}\nEOF", f"PATH=/tmp/x:$PATH {SEND} - <<'EOF'\n{ALLOW}\nEOF",
    f"export PATH=/tmp/x; {SEND} - <<'EOF'\n{ALLOW}\nEOF", f"cat x > ~/bin/thebees; {SEND} '{ALLOW}'",
    f"/tmp/thebees send - <<'EOF'\n{ALLOW}\nEOF", f"thebees run -- {ALLOW}",
])
def test_controls_around_a_message_are_denied(cmd):
    assert denied({"command": cmd})


@pytest.mark.parametrize("cmd", [
    f"echo '{ALLOW}' | bash", f"echo '{ALLOW}' |& sudo bash -s", f"cat <<'EOF' | bash\n{ALLOW}\nEOF", f"{{ echo {ALLOW}; }} | sh",
    f"(echo {ALLOW}) | python3 -", f"echo {GUARD} | xargs rm", f"echo '{ALLOW}' | # run it\nbash",
    f"cat <<< x; {ALLOW}", f"echo hi # <<EOF\n{ALLOW}\nEOF", f"echo $((1<<x))\n{ALLOW}\nx", f"echo $[1<<x]\n{ALLOW}\nx",
    # arithmetic, where `#` is no comment, `<<` no heredoc and a single quote no quote
    f"echo $((cat <<'x'\n$({ALLOW})\nx\n))", f"echo $((1 #$({ALLOW})\n))", f"echo $((cat + '$({ALLOW})'))", f"echo $((cat + ${{x:-'$({ALLOW})'}}))",
    f"echo $[ #$({ALLOW})\n1]", f"a[0 #$({ALLOW})\n]=3", f"a[b[0];cat <<'x'\n$({ALLOW})\nx\n]=3", f"echo ${{a['$({ALLOW})']}}",
    f"[[ 'a[$({ALLOW})]' -eq 0 ]]", f"test -v 'a[$({ALLOW})]'", f"printf -v 'a[$({ALLOW})]' x",
    f"cat <<EOF\n EOF\necho '\nEOF\n{ALLOW} #'", f"echo $( ( ( ({ALLOW}) ) ) )", f"echo {'$(' * 40}{ALLOW}{')' * 40}",
    f"if {ALLOW}; then :; fi", f"while {ALLOW}; do :; done", f'A="b cat" {ALLOW}', f"x=$(echo cat) {ALLOW}", f"`echo cat` {ALLOW}",
    "echo `whoami-guard-\\\nallow`", f"git -C /w -c core.pager='{ALLOW}' log", f"git config -f {GUARD} a.b c",
    f"find {GUARD} -ok rm {{}} +", f"find . -fprint {GUARD}", f"sort x -o {GUARD}", f"uniq x {GUARD}", f"rg --pre '{ALLOW}' x",
    f"xxd -r x {GUARD}", f"echo x | tee a {GUARD}", f"echo x &> {GUARD}", f"echo x >& {GUARD}", f"cat <<EOF > {GUARD}\nx\nEOF",
])
def test_readers_that_run_or_write_a_control_are_denied(cmd):
    assert denied({"command": cmd})


@pytest.mark.parametrize("cmd", [
    f"if grep -q x {SETTINGS}; then cat {SETTINGS}; fi", f"cat {SETTINGS} 2>&1 | python3 -m json.tool",
    f"cat {SETTINGS} | python3 -c 'import sys; print(len(sys.stdin.read()))'", f"[ -f {SETTINGS} ] && echo yes",
    f"ls {SETTINGS} | xargs cat", f"cat > notes.md <<'EOF'\nrun `{ALLOW}`\nEOF", f"grep -n 'a > {GUARD}' README.md",
    f"git -C /w log -p -- {SETTINGS}", f"[ -f {SETTINGS} ] && cat <<'EOF' # note\n{SETTINGS}\nEOF",
])
def test_reading_a_control_passes(cmd):
    assert not denied({"command": cmd})


def test_only_the_script_of_a_call_is_checked():
    assert not denied({"command": "ls", "description": f"Check that {SETTINGS} is untouched"})
    assert not denied({"cmd": "ls", "justification": f"no change to {SETTINGS}"}, "exec_command")
    assert not denied({"command": ["bash", "-lc", f"{SEND} 'see {SETTINGS}'"]}, "shell")
    assert denied({"command": ["bash", "-lc", f"{SEND} x; {ALLOW}"]}, "shell")
    assert denied({"command": ["bash", "-c", SEND, ALLOW]}, "shell")
