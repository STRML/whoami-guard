"""Split a POSIX shell line into every command it runs, at any depth, and tell them apart from the text they carry.

`parse` returns pipelines; a command inside `$(...)`, backticks, `<(...)` or `(...)` is a pipeline of its own as well as
part of the text around it. Quoted text and the body of a heredoc with a quoted delimiter run nothing. Where shells
disagree, or the line is cut, `parse` raises `Unparsed`, so a caller never mistakes a guess for an answer.
"""
import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property
from typing import NamedTuple

MAX_DEPTH = 32
MAX_STEPS = 10_000  # quotes, operators and expansions in one line; a real command stays far below
MAX_WRAPPED = 200  # words after `sudo`, `env`, ... that are searched for the command they run

_PLAIN = re.compile(r"""[^\\'"$`<>;|&()#\n]+""")
_PLAIN_EXPANDED = re.compile(r"""[^\\'"$`}]+""")
_ANSI_QUOTE = re.compile(r"\$'((?:[^'\\]|\\.)*+)'", re.S)
_ANSI_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|c(.)|(.))", re.S)
_ANSI_CONTROLS = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
                  **{c: c for c in "\\'\"?"}}
_ARITHMETIC = re.compile(r"""\(\([^()'"`\n]*\)\)""")
_BACKTICKS = re.compile(r"`((?:[^`\\]|\\.)*+)`", re.S)
_HEREDOC = re.compile(r"""<<(-?)[ \t]*((?:[^\s\\'"`$;&|<>()]|\\.|'[^'\n]*'|"[^"\n]*")++)(?![$`]|\\\r?\n)""")
_REDIRECT = re.compile(r"&>>|&>|>>|>\||>&|<>|<&|[<>]")
_DESCRIPTOR = re.compile(r"\d+|\{\w+\}")
_BRACKET = re.compile(r"[\[\]]")
_CASE = re.compile(r"\bcase\s")
_BLANKS = re.compile(r"[ \t\r]+")
_DOUBLE_ESCAPE = re.compile(r'\\([\\"$`])')
_CONTINUED = re.compile(r"\\(\n|.)", re.S)
_JOINED = frozenset({"$(", "${", "$[", "$'", '$"', *(a + b for a in "<>&|" for b in "(<>&|")})
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=")

KEYWORDS = frozenset({"if", "while", "until", "then", "do", "else", "elif", "time", "!", "{"})
GROUP_STARTS = frozenset({"{", "if", "while", "until", "for", "select", "case"})
GROUP_ENDS = frozenset({"}", "done", "fi", "esac"})
DISCARDS = frozenset({"/dev/null", "1", "2"})  # redirection targets that keep nothing
# commands that only print what they read, whatever their options (`rg`: all but `--pre`)
PURE_READERS = frozenset({"cat", "grep", "egrep", "fgrep", "rg", "ls", "head", "tail", "wc", "echo", "cut", "tr", "diff",
                          "stat", "file", "du", "df", "realpath", "readlink", "dirname", "basename", "pwd", "md5", "md5sum",
                          "shasum", "sha256sum", "cksum", "cmp", "nl", "od", "test", "["})

_DECLARE = frozenset({"function", "declare", "typeset", "local", "readonly", "export"})
_AFTER_DEFINITION = frozenset({"", " ", "\t", "\r", "\n", ";", "&", "|", ")", "{", "("})
_WRAPPERS = frozenset({"sudo", "doas", "env", "exec", "command", "builtin", "nohup", "time", "nice", "ionice", "timeout",
                       "stdbuf", "setsid", "caffeinate", "arch", "busybox", "noglob", "nocorrect", "coproc"})
_RUN_THEIR_INPUT = frozenset({"eval", "source", ".", "su", "parallel", "at", "batch", "crontab", "iex", "invoke-expression"})
_STDIN_PATHS = ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0")
_STDIN = frozenset({"-", *_STDIN_PATHS})
_EXPANDS = re.compile(r"[$`{]")
_AWK_RUNS = re.compile(r"""system\s*\(|\|\s*(?:getline|"|&)""")
_SHELL = re.compile(r"(?:ba|z|da|k|fi|a|c|tc|mk)?sh")
_POWERSHELL_CODE = r"(?i:c(?:om\w*)?|f(?:i\w*)?|e(?:c|nc\w*)?)\b"
# language: options that take no value and no code, and options that bring the code (`-c CODE`, `-m MODULE`)
_LANGUAGES = {
    name: (re.compile(rf"-[{plain}]+"), re.compile(rf"-[{plain}]*(?:{code}).*|--(?:eval|print)\b.*", re.S))
    for name, plain, code in (
        ("python", "bBdEhiIOPqsSuvVx", "[cm]"), ("perl", "aclnpsStTuUwWX0", "[eE]"), ("ruby", "alnpsSvwW", "e"),
        ("node", "i", "[ep]"), ("php", "nqHC", "[rfBREF]"), ("osascript", "i", "e"), ("lua", "iEv", "e"),
        ("expect", "di", "c"), ("tclsh", "-", "(?!)"), ("pwsh", "-", _POWERSHELL_CODE), ("powershell", "-", _POWERSHELL_CODE))
}
_XARGS_FLAG = re.compile(r"-[0prtxoeil]*(?:(?P<value>[ILnPsEdaJRS])(?P<given>.+)?|[eil].*)?", re.S)
_XARGS_LONG = re.compile(r"--(?:null|no-run-if-empty|verbose|interactive|exit|open-tty|show-limits|eof|replace|[\w-]+=.*)", re.S)


class Unparsed(ValueError):
    """What the line runs cannot be told for sure."""


class Redirect(NamedTuple):
    operator: str
    target: str
    raw: str  # the target as written


@dataclass
class Stage:
    """One command of a pipeline."""

    text: str = ""  # quotes kept, continued lines joined, comments and heredoc bodies left out
    comment: str = ""  # after the command, on its line
    words: list[str] = field(default_factory=list)  # quotes removed, expansions kept as text, redirections left out
    redirects: list[Redirect] = field(default_factory=list)
    bodies: list[str] = field(default_factory=list)  # heredoc text on its stdin or inside its words
    live: list[str] = field(default_factory=list)  # substitutions the shell runs to build its words or its stdin

    @cached_property
    def command(self) -> list[str]:
        """The program and its arguments, after keywords (`if`, `{`) and assignments."""
        start = 0
        while start < len(self.words) and (self.words[start] in KEYWORDS or _ASSIGNMENT.match(self.words[start])):
            start += 1
        return self.words[start:]

    @property
    def program(self) -> str:
        return bin_name(self.command[0]) if self.command else ""

    @property
    def subshell(self) -> bool:
        """`(...)`, whose commands are pipelines of their own."""
        return len(self.command) == 1 and self.command[0].startswith("(")

    @property
    def opens_group(self) -> bool:
        """What it reads goes to every command up to the end of the group."""
        keywords = len(self.words) - len(self.command)
        return self.subshell or not GROUP_STARTS.isdisjoint(self.words[:keywords + 1])

    @property
    def ends_group(self) -> bool:
        """What it writes comes from every command since the start of the group."""
        return not GROUP_ENDS.isdisjoint(self.words[:1])

    @property
    def defines(self) -> bool:
        """A function or alias: a name that runs something else from here on."""
        return self.program.endswith("()") or self.command[1:2] == ["()"] or self.program in ("function", "alias")

    @property
    def writes(self) -> list[Redirect]:
        """Output redirections that keep what they are given."""
        return [r for r in self.redirects if (">" in r.operator) and r.target not in DISCARDS]


def parse(line: str) -> list[list[Stage]]:
    pipelines: list[list[Stage]] = []
    _Parser(line, pipelines, 0, iter(range(MAX_STEPS))).commands()
    return pipelines


def words(text: str) -> list[str]:
    """The words of a line that is one command."""
    pipelines = parse(text)
    if len(pipelines) != 1 or len(pipelines[0]) != 1:
        raise Unparsed("not one command")
    return pipelines[0][0].words


def script(value) -> str:
    """The shell text of a `command` field; `["bash", "-lc", SCRIPT]` (Codex) is SCRIPT."""
    if isinstance(value, str):
        return value
    if not isinstance(value, list):
        return ""
    argv = list(map(str, value))
    wrapped = len(argv) == 3 and bin_name(argv[0]) in ("bash", "sh", "zsh") and argv[1] in ("-c", "-lc")
    return argv[2] if wrapped else argv[0] if len(argv) == 1 else shlex.join(argv)


def bin_name(word: str) -> str:
    return re.split(r"[/\\]", word)[-1].lower().removesuffix(".exe")


def runs_stdin(stage: Stage) -> bool:
    """The command takes what is piped into it as code (`| bash`, `| python3 -`, `| xargs rm`), or a substitution may
    read it to build the command (`| sh "$(cat)"`)."""
    return _reads_code(stage.command) or bool(stage.live) and stage.program not in PURE_READERS


def _reads_code(command: list[str]) -> bool:
    if not command:
        return False
    name, args = bin_name(command[0]), command[1:]
    if "$" in command[0] or "`" in command[0] or name in _RUN_THEIR_INPUT:
        return True
    if name in _WRAPPERS:
        return _wrapped_reads_code(name, args)
    if name == "xargs":
        return _xargs_runs_input(args)
    if _SHELL.fullmatch(name):
        return _shell_reads_code(args)
    if language := _LANGUAGES.get(name.rstrip("0123456789.")):
        return _interpreter_reads_code(*language, args)
    if name.endswith("awk"):
        return any(map(_AWK_RUNS.search, args))
    return name not in PURE_READERS and ("-f -" in " ".join(args) or any(a.endswith(_STDIN_PATHS) for a in args))


def _wrapped_reads_code(name: str, args: list[str]) -> bool:
    """Any word may be the wrapped command: which options take a value differs between systems."""
    if len(args) > MAX_WRAPPED or name == "sudo" and any(re.match(r"-\w*[si]|--shell|--login", a) for a in args):
        return True
    return any(_reads_code(args[k:]) for k in range(len(args)) if bin_name(args[k]) not in _WRAPPERS)


def _xargs_runs_input(args: list[str]) -> bool:
    k, values = 0, []
    while k < len(args) and args[k].startswith("-") and args[k] != "--":
        flag = _XARGS_FLAG.fullmatch(args[k])
        if not flag and not _XARGS_LONG.fullmatch(args[k]):
            return True
        apart = flag and flag["value"] and not flag["given"]
        values += args[k + 1:k + 2] if apart else [args[k].partition("=")[2], args[k].partition("i")[2], flag and flag["given"]]
        k += 2 if apart else 1
    target = args[k + 1:] if args[k:k + 1] == ["--"] else args[k:]
    if not target:
        return False  # it prints them
    replaced = any(value and value in target[0] for value in values)  # `-I cat cat` runs what it reads
    return replaced or bin_name(target[0]) not in PURE_READERS or any(a.startswith("--pre") for a in target)


def _shell_reads_code(args: list[str]) -> bool:
    inline = value = False
    for k, arg in enumerate(args):
        if value:
            value = False
        elif arg == "--":
            args = args[k + 1:k + 2]
            return not args or (_script_reads_code(args[0]) if inline else _may_be_stdin(args[0]))
        elif arg.startswith("--"):
            value = arg in ("--rcfile", "--init-file", "--emulate")
            inline = inline or arg.startswith("--command")
        elif arg[:1] in ("-", "+") and len(arg) > 1:
            inline = inline or arg[0] == "-" and "c" in arg
            if "s" in arg and not inline:
                return True
            value = "o" in arg or "O" in arg
        else:
            return _script_reads_code(arg) if inline else _may_be_stdin(arg)
    return True


def _may_be_stdin(script: str) -> bool:
    """`bash $x` and `bash {,}` read stdin when the word expands to nothing."""
    return script in _STDIN or _EXPANDS.search(script) is not None


def _script_reads_code(text: str) -> bool:
    try:
        return any(runs_stdin(stage) for pipeline in parse(text) for stage in pipeline)
    except Unparsed:
        return True


def _interpreter_reads_code(plain: re.Pattern, code: re.Pattern, args: list[str]) -> bool:
    unsure = False  # an option that may take the next word as its value
    for k, arg in enumerate(args):
        if _may_be_stdin(arg):
            return True
        if code.fullmatch(arg):
            return args[k + 1:k + 2] == ["-"]
        if not arg.startswith("-"):
            return unsure
        unsure = not plain.fullmatch(arg)
    return True


def _open_brackets(text: str, depth: int) -> int:
    for bracket in _BRACKET.findall(text):
        depth = depth + 1 if bracket == "[" else max(0, depth - 1)
    return depth


def _unquote(raw: str) -> str:
    """One quoted, escaped or expanded piece of a word, as the command gets it."""
    if raw.startswith("$'"):
        return _ANSI_ESCAPE.sub(_ansi_character, raw[2:-1])
    if raw.startswith("'"):
        return raw[1:-1]
    if raw.startswith('"'):
        return _DOUBLE_ESCAPE.sub(r"\1", raw[1:-1])
    return raw[1:] if raw.startswith("\\") else raw


def _ansi_character(m: re.Match) -> str:
    hexadecimal = m[1] or m[2] or m[3]
    if hexadecimal or m[4]:
        code = int(hexadecimal, 16) if hexadecimal else int(m[4], 8) & 0xFF
        return chr(code) if code <= 0x10FFFF else ""
    return chr(ord(m[5]) & 0x1F) if m[5] else _ANSI_CONTROLS.get(m[6], m[0])


class _Words:
    """Collects the words and redirections of one stage."""

    def __init__(self, stage: Stage):
        self.stage, self.operator = stage, ""
        self.raw: list[str] = []
        self.word: list[str] = []

    def add(self, raw: str, word: str) -> None:
        self.raw.append(raw)
        self.word.append(word)

    def plain(self, text: str) -> None:
        first, *rest = _BLANKS.split(text)
        if first:
            self.add(first, first)
        if not rest:
            return
        self.end()
        *whole, last = rest
        if whole and self.operator:
            target = whole.pop(0)
            self.add(target, target)
            self.end()
        self.stage.words += whole
        if last:
            self.add(last, last)

    def redirect(self, operator: str) -> None:
        if _DESCRIPTOR.fullmatch("".join(self.raw)):
            self.raw, self.word = [], []
        self.end()
        self.operator = operator

    def end(self) -> None:
        if not self.raw:
            return
        raw, word = "".join(self.raw), "".join(self.word)
        if not self.operator:
            self.stage.words.append(word)
        elif ">" in self.operator and raw.startswith("!"):
            raise Unparsed("`>!` is an operator in some shells only")
        else:
            self.stage.redirects.append(Redirect(self.operator, word, raw))
        self.raw, self.word, self.operator = [], [], ""


class _Parser:
    def __init__(self, line: str, pipelines: list[list[Stage]], depth: int, steps: Iterator[int]):
        self.line, self.pipelines, self.depth, self.steps = line, pipelines, depth, steps
        self.i = 0
        self.out: list[str] = []
        self.heredocs: list[tuple[Stage, str, bool, bool]] = []
        self.bodies: list[str] = []  # of every heredoc so far

    def commands(self, closer: str = "", arithmetic: bool = False) -> None:
        line, opened, outer_heredocs = self.line, len(self.out), len(self.heredocs)
        pipeline: list[Stage] = []
        stage, mark = Stage(), opened
        word = _Words(stage)
        brackets = 0  # after `name[` bash reads on to the `]` as arithmetic, across separators and lines

        def end_stage(separator: str, ends_pipeline: bool = True) -> None:
            nonlocal pipeline, stage, word, mark
            word.end()
            stage.text = "".join(self.out[mark:]).strip()
            if pipeline and not stage.text and separator != "\n":
                raise Unparsed("some shells go on to the next command for what the pipe feeds")
            if stage.text:
                pipeline.append(stage)
            if ends_pipeline and pipeline:
                self.pipelines.append(pipeline)
                pipeline = []
            self.out.append(separator)
            self.i += len(separator)
            stage, mark = Stage(), len(self.out)
            word = _Words(stage)

        while self.i < len(line):
            if m := _PLAIN.match(line, self.i):
                brackets = _open_brackets(m.group(0), brackets)
                word.plain(m.group(0))
                self._take(m.end())
                continue
            self._step()
            c, two, start = line[self.i], line[self.i:self.i + 2], len(self.out)
            in_math = arithmetic or brackets > 0
            if c == ")" and closer:
                if _CASE.search("".join(self.out[opened:])):
                    raise Unparsed("`)` may end a case pattern")
                if len(self.heredocs) > outer_heredocs:
                    raise Unparsed("shells disagree on a heredoc body outside its `$(...)`")
                end_stage(c)
                return
            if c == "#" and self._starts_word():
                if in_math:
                    raise Unparsed("`#` in arithmetic starts no comment")
                end = line.find("\n", self.i)
                end = len(line) if end < 0 else end
                stage.comment, self.i = line[self.i:end], end
            elif two == "<<":
                self._here(stage, word, in_math)
            elif c in "<>" and two not in ("<(", ">(") or two == "&>":
                operator = _REDIRECT.match(line, self.i).group(0)
                word.redirect(operator)
                self._take(self.i + len(operator))
            elif c == "|" and two != "||":
                end_stage("|&" if two == "|&" else c, ends_pipeline=False)
            elif c == "\n":
                after_pipe = bool(pipeline) and not "".join(self.out[mark:]).strip()
                end_stage(c, ends_pipeline=not after_pipe)
                self._bodies()
            elif c in ";&|)":
                end_stage(c)
            else:
                if two == "()":
                    self._check_definition([*stage.words, *word.raw])
                self._piece(stage, arithmetic, in_math)
                if raw := "".join(self.out[start:]):
                    dropped = raw == "$" and line.startswith('"', self.i)  # `$"..."` is `"..."`
                    word.add(raw, "" if dropped else _unquote(raw))
        if closer or self.heredocs:
            raise Unparsed("the line is cut")
        end_stage("")

    def _piece(self, stage: Stage, arithmetic: bool, in_math: bool) -> None:
        """A quote, escape, expansion or bracket: part of a word."""
        c, two = self.line[self.i], self.line[self.i:self.i + 2]
        if c == "\\" and two[1:] in (";", "|", "&"):
            raise Unparsed("an argument, or a separator where `\\` is a path separator (`dir C:\\&x`)")
        if arithmetic and (c == "'" or two == "$'"):
            raise Unparsed("a single quote in arithmetic does not quote")
        if two == "$[":
            raise Unparsed("`$[` is arithmetic in some shells only")
        if c == "\\":
            self._escape()
        elif two == "$'":
            self._ansi_quote()
        elif c in "'\"":
            self._quote(stage)
        elif c in "$`":
            self._expansion(stage, bare=not arithmetic)
        elif c == "(":
            if two == "((" and not in_math:
                raise Unparsed("`((` is arithmetic in some shells, two subshells in others")
            self._parens(stage, in_math)
        else:
            self._take(self.i + 1)

    def _check_definition(self, before: list[str]) -> None:
        """zsh defines all of `cat f a=() command` as functions and runs them later."""
        after = self.line[self.i + 2:self.i + 3]
        if after not in _AFTER_DEFINITION or len(before) > 1 and before[0] not in _DECLARE:
            raise Unparsed("shells disagree on what `()` defines")

    def _starts_word(self) -> bool:
        before = self.out[-1] if self.out else "\n"
        if before.endswith(")"):
            raise Unparsed("`#` after `)` is a comment after a subshell, text after a substitution")
        return before[-1:] in (" ", "\t", "\n", ";", "|", "&", "(") and not before.startswith("\\")

    def _step(self) -> None:
        if next(self.steps, None) is None:
            raise Unparsed("too long to follow")

    def _take(self, end: int) -> None:
        self.out.append(self.line[self.i:end])
        self.i = end

    def _ansi_quote(self) -> None:
        m = _ANSI_QUOTE.match(self.line, self.i)
        if not m or "\\'" in m.group(1).replace("\\\\", ""):
            raise Unparsed("unclosed, or a quote that ends earlier where `$'` is no operator")
        self._take(m.end())

    def _escape(self) -> None:
        if self.line.startswith("\\\n", self.i):
            self.i += 2
            if (self.out[-1][-1:] if self.out else "") + self.line[self.i:self.i + 1] in _JOINED:
                raise Unparsed("an operator cut by a continued line")
        elif self.line.startswith("\\\r\n", self.i):
            self.i += 3
        else:
            self._take(self.i + 2)

    def _quote(self, stage: Stage) -> None:
        if self.line[self.i] == "'":
            end = self.line.find("'", self.i + 1)
            if end < 0:
                raise Unparsed("unclosed quote")
            self._take(end + 1)
        else:
            self._take(self.i + 1)
            self._expanded(stage, '"', bare=False)

    def _expanded(self, stage: Stage, closer: str, bare: bool) -> None:
        """Text the shell expands but does not split into commands: a double-quoted string (`closer` is `"`), a
        `${...}` (`}`) or a heredoc body (empty). `bare`: no double quotes or heredoc around it."""
        subscript = False
        while self.i < len(self.line):
            if m := _PLAIN_EXPANDED.match(self.line, self.i):
                subscript = subscript or "[" in m.group(0)
                self._take(m.end())
                continue
            self._step()
            c = self.line[self.i]
            if c == closer:
                self._take(self.i + 1)
                return
            if c == "\\":
                self._escape()
            elif closer == "}" and (c in "'\"" or self.line.startswith("$'", self.i)):
                if not bare or subscript and c != '"':
                    raise Unparsed("shells disagree on quotes in a quoted `${...}` or a subscript")
                if c == "$":
                    self._ansi_quote()
                else:
                    self._quote(stage)
            elif c in "$`":
                self._expansion(stage, bare)
            else:
                self._take(self.i + 1)
        if closer:
            raise Unparsed("unclosed quote or brace")

    def _nested(self, run, *args) -> None:
        if self.depth >= MAX_DEPTH:
            raise Unparsed("nested too deep")
        self.depth += 1
        run(*args)
        self.depth -= 1

    def _expansion(self, stage: Stage, bare: bool) -> None:
        line = self.line
        if line.startswith("$(", self.i):
            self._take(self.i + 1)
            self._parens(stage, False)
        elif line.startswith("${", self.i):
            self._take(self.i + 2)
            self._nested(self._expanded, stage, "}", bare)
        elif m := _BACKTICKS.match(line, self.i):
            inner = re.sub(r"\\([\\`$])" if bare else r"\\([\\`$\"])", r"\1", m.group(1))
            stage.live.append(inner)
            parser = _Parser(inner, self.pipelines, self.depth, self.steps)
            self._nested(parser.commands)
            stage.bodies += parser.bodies
            self.bodies += parser.bodies
            self._take(m.end())
        else:
            self._take(self.i + 1)

    def _parens(self, stage: Stage, arithmetic: bool) -> None:
        if m := _ARITHMETIC.match(self.line, self.i):
            self._take(m.end())
            return
        substitution = self.line[self.i - 1:self.i] in ("$", "<", ">", "=")
        arithmetic = arithmetic or self.line.startswith("((", self.i)
        start, mark, waiting, bodies = self.i, len(self.out), bool(self.heredocs), len(self.bodies)
        self._take(self.i + 1)
        self._nested(self.commands, ")", arithmetic)
        if waiting and "\n" in self.line[start:self.i]:
            raise Unparsed("shells disagree on where a heredoc before a substitution starts")
        stage.bodies += self.bodies[bodies:]
        if substitution:
            stage.live.append("".join(self.out[mark:]))

    def _here(self, stage: Stage, word: _Words, in_math: bool) -> None:
        if self.line.startswith("<<<", self.i):
            word.redirect("<<<")
            self._take(self.i + 3)
            return
        m = _HEREDOC.match(self.line, self.i)
        if in_math or not m:
            raise Unparsed("`<<` may be a shift")
        delimiter = re.sub(r"\\(.)|['\"]", r"\1", m.group(2))
        self.heredocs.append((stage, delimiter, bool(m.group(1)), delimiter != m.group(2)))
        word.redirect("<<")
        word.add(m.group(2), delimiter)
        word.end()
        self._take(m.end())

    def _bodies(self) -> None:
        pending, self.heredocs = self.heredocs, []
        for n, (stage, delimiter, tabs, literal) in enumerate(pending):
            self.i += bool(n)  # the newline after the delimiter of the body before
            end, after = self._body_end(delimiter, tabs)
            body = self.line[self.i:end]
            self.i = after
            stage.bodies.append(body)
            self.bodies.append(body)
            if literal:
                continue
            self._check_continued(body, delimiter, tabs)
            parser = _Parser(body, self.pipelines, self.depth, self.steps)
            self._nested(parser._expanded, stage, "", False)
            self.bodies += parser.bodies

    def _check_continued(self, body: str, delimiter: str, tabs: bool) -> None:
        """`\\` at the end of a line joins it with the next, which may make or unmake the delimiter."""
        if "\\\n" not in body:
            return
        joined = _CONTINUED.sub(lambda m: "" if m[1] == "\n" else m[0], body)
        if not joined.endswith("\n") or delimiter in (joined.replace("\t", "") if tabs else joined).split("\n"):
            raise Unparsed("shells disagree on a heredoc delimiter on a continued line")

    def _body_end(self, delimiter: str, tabs: bool) -> tuple[int, int]:
        """(end of the body, start of the line after the delimiter)."""
        at = self.i - 1
        while delimiter and (at := self.line.find(delimiter, at + 1)) >= 0:
            start, end = at, at + len(delimiter)
            while tabs and start > self.i and self.line[start - 1] == "\t":
                start -= 1
            if start > self.i and self.line[start - 1] != "\n":
                continue
            if self.line[end:end + 1] in ("", "\n"):
                return start, end  # the newline stays: it ends the command after the last body
            if self.line[end] == ")":
                raise Unparsed("shells disagree on a delimiter followed by `)`")
        raise Unparsed("heredoc without an end")
