"""No input may outrun the hook timeout: a hook that times out lets the call through. CPU time, so a busy machine does not
fail the test."""
import re
import time
from pathlib import Path

import pytest

from egress_guard import fuzzy, hook, scan, shell
from egress_guard.scan import Identity, scan_tool_call

SIZE = 100_000
IDENTITY = Identity(emails=["jan.kowalski84@gmail.com"], names=["Jan Kowalski"], own_hosts=["*.corp.example"])
CONTROL = " whoami-guard-allow"
MODULES = (scan, hook, fuzzy, shell)
# patterns only ever matched at one known position; a search would start them everywhere
ANCHORED = {"_URL_TOKEN", "_PLAIN_SUB", "_SED_READ", "_REPO_OWNER", "_DOMAIN", "_BOARD_FILE", "_BUILT_OPTION", "_ASSIGNMENT",
            "_LANGUAGES", "_XARGS_FLAG", "_XARGS_LONG"}
UNITS = (" ", "\n", "a", "a.", "1", '"', "${", "((a", "[ ", "<<a ", ">a", "a=b ", "a@b.", "--author=", "co-authored-by:<", "test -",
         "printf ", "http://", "node -a ", "-", "-a ", "git", "$'", "\\", "{", "/", "=", "|", CONTROL)


def cpu_ms(run) -> float:
    start = time.process_time()
    run()
    return (time.process_time() - start) * 1000


def under(limit, run) -> bool:
    """In one of two runs: a garbage collection in the first says nothing about the code."""
    return any(cpu_ms(run) < limit for _ in range(2))


def compiled(name, value):
    """Every pattern in a module constant, however deep in its tables."""
    value = getattr(value, "rx", value)
    if isinstance(value, re.Pattern):
        yield name, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from compiled(f"{name}[{key}]", item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for n, item in enumerate(value):
            yield from compiled(f"{name}[{n}]", item)


def patterns():
    for module in MODULES:
        for name, value in vars(module).items():
            for full_name, pattern in compiled(name, value):
                for run in (pattern.match, pattern.fullmatch) if name in ANCHORED else (pattern.search,):
                    yield f"{module.__name__}.{full_name}", run


@pytest.mark.parametrize("unit", UNITS)
def test_every_searched_pattern_is_linear(unit):
    text = unit * (SIZE // len(unit)) + "\n!"
    assert [name for name, run in patterns() if not under(50, lambda r=run: r(text))] == []


def test_patterns_inside_tables_are_checked():
    assert {"egress_guard.hook._ACTING_OPTION[git]", "egress_guard.scan._DL_OUT_SPEC[curl][1]"} <= {name for name, _ in patterns()}


def test_an_anchored_pattern_is_never_searched():
    source = "".join(Path(module.__file__).read_text(encoding="utf-8") for module in MODULES)
    assert re.findall(rf"\b(?:{'|'.join(ANCHORED)})(?:\.(?:search|finditer|findall|sub|split)|\[[^\]]*\]\.search)\b", source) == []


COMMANDS = {
    "git -c": "git" + " -c x" * 40,
    "git repeated": "git " + "git" * (SIZE // 3) + CONTROL,
    "git output": "git log " + "x --outpu " * (SIZE // 10) + CONTROL,
    "git options": "git " + "-C a " * (SIZE // 5) + CONTROL,
    "wrappers": "echo " + CONTROL + "| env " + "bash -o " * (SIZE // 8),
    "wrapped few": "echo " + CONTROL + "| env " + "bash -o " * 99,
    "xargs": "echo " + CONTROL + "| xargs " + "-I " * (SIZE // 3),
    "braces": "find " + "{" * SIZE + CONTROL,
    "commits": "git commit -F a; " * (SIZE // 17),
    "folders": "cd a; git commit -F b; " * (SIZE // 23),
    "continued heredoc": "cat <<E\n" + "a\\\n" * (SIZE // 3) + "\nE\n" + CONTROL,
    "nested heredocs": "echo " + "$(" * 30 + "cat <<'E'\n" + "a " * (SIZE // 2) + CONTROL + "\nE\n" + ")" * 30,
    "git values": "git" + " -c git" * (SIZE // 7),
    "authors": "git commit " + "--author=" * (SIZE // 9),
    "trailers": "git commit -m '" + "co-authored-by:<a " * (SIZE // 18),
    "message files": "git commit " + "-F a " * (SIZE // 5),
    "redirects": ">" * SIZE + CONTROL,
    "targets": ">a" * (SIZE // 2) + CONTROL,
    "finds": "find " * (SIZE // 5) + CONTROL,
    "allows": "x " + "whoami-guard-allow" * (SIZE // 18),
    "backticks": "echo " + "`" * SIZE + CONTROL,
    "brackets": "a[" * (SIZE // 2) + CONTROL,
    "nesting": "echo " + "$(" * (SIZE // 2) + CONTROL,
    "heredocs": "".join(f"cat <<E{n}\n" for n in range(SIZE // 11)) + CONTROL,
    "blank heredoc": "cat <<E\n" + "\n" * SIZE + CONTROL,
    "sed": "sed -i '" + "s/a/b/;" * (SIZE // 7) + "' .egress-guard",
    "board post": "thebees send - <<'EOF'\n" + "settings.json `hook` it's (x) > y\n" * (SIZE // 34) + CONTROL + "\nEOF",
    "quoted post": "thebees send '" + "x" * SIZE + CONTROL + "'",
}


@pytest.mark.parametrize("name", COMMANDS)
def test_control_and_author_checks_stay_under_50_ms(name, tmp_path, monkeypatch):
    monkeypatch.setattr(hook, "HOME", tmp_path)
    event = {"tool_name": "Bash", "tool_input": {"command": COMMANDS[name]}, "cwd": str(tmp_path)}
    assert under(50, lambda: hook._touches_controls(event))
    assert under(50, lambda: hook._ai_author(event))


@pytest.mark.parametrize("before, unit", [
    ("", "x"), ("curl ", "'a' "), ("curl ", "a.py "), ("", "cd a; x.py; "), ("curl ", "http://"), ("ssh ", "a@"), ("curl ", "ł"), ("curl ", "$("),
    ("curl http://localhost:1/; ", "test -"), ("curl ", "Anna Kowalski "), ("curl a", "|a"), ("gh ", "-R a/b "), ("curl ", "#'\n"),
    ("ssh a.corp.example '", "echo a; "), ("curl a <<-A\n", "\tx\n"), ("curl a; ", "{ "), ("git config ", "${ "),
])
def test_a_scan_grows_with_its_input(before, unit):
    def run(size):
        scan_tool_call("Bash", {"command": before + unit * (size // len(unit))}, IDENTITY, cwd="/nonexistent", allow_loopback_curl=True)
    quarter = cpu_ms(lambda: run(SIZE // 4))
    assert under(min(1500, 8 * quarter + 20), lambda: run(SIZE)), f"{quarter:.0f} ms for a quarter; 4x is linear, 16x quadratic"
