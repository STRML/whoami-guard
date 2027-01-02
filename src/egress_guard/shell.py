"""Split a POSIX shell line into every command it runs, at any depth, and tell them apart from the text they carry.

`parse` returns pipelines; a command inside `$(...)`, backticks, `<(...)` or `(...)` is a pipeline of its own as well as
part of the text around it. Quoted text and the body of a heredoc with a quoted delimiter run nothing. Where shells
disagree, or the line is cut, `parse` raises `Unparsed`, so a caller never mistakes a guess for an answer.
"""
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

MAX_DEPTH = 32
MAX_STEPS = 10_000  # quotes, operators and expansions in one line; a real command stays far below

_PLAIN = re.compile(r"""[^\\'"$`<>;|&()#\n]+""")
_PLAIN_EXPANDED = re.compile(r"""[^\\'"$`}]+""")
_ANSI_QUOTE = re.compile(r"\$'(?:[^'\\]|\\.)*+'", re.S)
_ARITHMETIC = re.compile(r"""\(\([^()'"`\n]*\)\)""")
_BACKTICKS = re.compile(r"`((?:[^`\\]|\\.)*+)`", re.S)
_HEREDOC = re.compile(r"""<<(-?)[ \t]*((?:[^\s\\'"`$;&|<>()]|\\.|'[^'\n]*'|"[^"\n]*")++)(?![$`])""")
_REDIRECT = re.compile(r"(>>|>\||>&|<>|<&|[<>])(?:[ \t]|\\\r?\n)*+")
_WORD = re.compile(r"""(?:[^\s\\'"`;&|<>()]|\\.|'[^']*'|"(?:[^"\\]|\\.)*+")*+""", re.S)
_BRACKET = re.compile(r"[\[\]]")
_CASE = re.compile(r"\bcase\s")
_BLANKS = " \t\r\n"
_SPLIT_WORD = re.compile(r"""(?:[^ \t\r\n\\'"]++|\\.|'[^']*'|"(?:[^"\\]|\\.)*+")++""", re.S)
_QUOTING = re.compile(r"""\\(.)|'([^']*)'|"((?:[^"\\]|\\.)*+)\"""", re.S)


class Unparsed(ValueError):
    """What the line runs cannot be told for sure."""


@dataclass
class Stage:
    """One command of a pipeline."""

    text: str = ""  # quotes kept, continued lines joined, comments and heredoc bodies left out
    bodies: list[str] = field(default_factory=list)  # heredoc text on its stdin
    live: list[str] = field(default_factory=list)  # substitutions the shell runs to build its words or its stdin
    writes: list[str] = field(default_factory=list)  # targets of output redirections
    reads_file: bool = False


def parse(line: str) -> list[list[Stage]]:
    pipelines: list[list[Stage]] = []
    _Parser(line, pipelines, 0, iter(range(MAX_STEPS))).commands()
    return pipelines


def words(text: str) -> list[str]:
    """`shlex.split(text)` in linear time: shlex copies a word again for every character it adds to it."""
    out, end = [], 0
    for m in _SPLIT_WORD.finditer(text):
        if m.start() != end and text[end:m.start()].strip(_BLANKS):
            break
        out.append(_QUOTING.sub(_unquote, m.group(0)))
        end = m.end()
    if text[end:].strip(_BLANKS):
        raise ValueError("unclosed quote or escape")
    return out


def _unquote(m: re.Match) -> str:
    escaped, single, double = m.groups()
    if double is None:
        return escaped or single or ""
    return re.sub(r'\\([\\"])', r"\1", double)


def _open_brackets(text: str, depth: int) -> int:
    for bracket in _BRACKET.findall(text):
        depth = depth + 1 if bracket == "[" else max(0, depth - 1)
    return depth


class _Parser:
    def __init__(self, line: str, pipelines: list[list[Stage]], depth: int, steps: Iterator[int]):
        self.line, self.pipelines, self.depth, self.steps = line, pipelines, depth, steps
        self.i = 0
        self.out: list[str] = []
        self.heredocs: list[tuple[Stage, str, bool, bool]] = []

    def commands(self, closer: str = "", arithmetic: bool = False) -> None:
        line, opened, outer_heredocs = self.line, len(self.out), len(self.heredocs)
        pipeline: list[Stage] = []
        stage, mark = Stage(), opened
        brackets = 0  # after `name[` bash reads on to the `]` as arithmetic, across separators and lines

        def end_stage(separator: str, ends_pipeline: bool = True) -> None:
            nonlocal pipeline, stage, mark
            stage.text = "".join(self.out[mark:]).strip()
            if stage.text:
                pipeline.append(stage)
            if ends_pipeline and pipeline:
                self.pipelines.append(pipeline)
                pipeline = []
            self.out.append(separator)
            self.i += len(separator)
            stage, mark = Stage(), len(self.out)

        while self.i < len(line):
            if m := _PLAIN.match(line, self.i):
                brackets = _open_brackets(m.group(0), brackets)
                self._take(m.end())
                continue
            self._step()
            c, two = line[self.i], line[self.i:self.i + 2]
            in_math = arithmetic or brackets > 0
            if c == ")" and closer:
                if _CASE.search("".join(self.out[opened:])):
                    raise Unparsed("`)` may end a case pattern")
                if len(self.heredocs) > outer_heredocs:
                    raise Unparsed("shells disagree on a heredoc body outside its `$(...)`")
                end_stage(c)
                return
            if c == "\\" and two[1:] in ";|&":
                self._take(self.i + 1)  # a separator where `\` is a path separator (`dir C:\&x`)
            elif c == "\\":
                self._escape()
            elif arithmetic and (c == "'" or two == "$'"):
                raise Unparsed("a single quote in arithmetic does not quote")
            elif two == "$'":
                self._take_match(_ANSI_QUOTE)
            elif c in "'\"":
                self._quote(stage)
            elif two == "$[":
                raise Unparsed("`$[` is arithmetic in some shells only")
            elif c in "$`":
                self._expansion(stage, bare=not arithmetic)
            elif c == "(":
                self._parens(stage, in_math)
            elif c == "#" and self._starts_word():
                if in_math:
                    raise Unparsed("`#` in arithmetic starts no comment")
                end = line.find("\n", self.i)
                self.i = len(line) if end < 0 else end
            elif two == "<<":
                self._here(stage, in_math)
            elif c in "<>":
                self._redirect(stage)
            elif c == "&" and two == "&>":
                self._take(self.i + 1)
            elif c == "|" and two != "||":
                end_stage("|&" if two == "|&" else c, ends_pipeline=False)
            elif c == "\n":
                after_pipe = bool(pipeline) and not "".join(self.out[mark:]).strip()
                end_stage(c, ends_pipeline=not after_pipe)
                self._bodies()
            elif c in ";&|)":
                end_stage(c)
            else:
                self._take(self.i + 1)
        if closer or self.heredocs:
            raise Unparsed("the line is cut")
        end_stage("")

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

    def _take_match(self, rx: re.Pattern) -> None:
        m = rx.match(self.line, self.i)
        if not m:
            raise Unparsed("unclosed quote")
        self._take(m.end())

    def _escape(self) -> None:
        if self.line.startswith("\\\n", self.i):
            self.i += 2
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
            elif c in "$`":
                self._expansion(stage, bare)
            elif c in "'\"" and closer == "}":
                if not bare or subscript and c == "'":
                    raise Unparsed("shells disagree on quotes in a quoted `${...}` or a subscript")
                self._quote(stage)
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
            self._nested(lambda: _Parser(inner, self.pipelines, self.depth, self.steps).commands())
            self._take(m.end())
        else:
            self._take(self.i + 1)

    def _parens(self, stage: Stage, arithmetic: bool) -> None:
        if m := _ARITHMETIC.match(self.line, self.i):
            self._take(m.end())
            return
        substitution = self.line[self.i - 1:self.i] in ("$", "<", ">", "=")
        arithmetic = arithmetic or self.line.startswith("((", self.i)
        start, mark, waiting = self.i, len(self.out), bool(self.heredocs)
        self._take(self.i + 1)
        self._nested(self.commands, ")", arithmetic)
        if waiting and "\n" in self.line[start:self.i]:
            raise Unparsed("shells disagree on where a heredoc before a substitution starts")
        if substitution:
            stage.live.append("".join(self.out[mark:]))

    def _here(self, stage: Stage, in_math: bool) -> None:
        if self.line.startswith("<<<", self.i):
            self._take(self.i + 3)
            return
        m = _HEREDOC.match(self.line, self.i)
        if in_math or not m:
            raise Unparsed("`<<` may be a shift")
        word = m.group(2)
        delimiter = re.sub(r"\\(.)|['\"]", r"\1", word)
        self.heredocs.append((stage, delimiter, bool(m.group(1)), delimiter != word))
        self._take(m.end())

    def _bodies(self) -> None:
        pending, self.heredocs = self.heredocs, []
        for n, (stage, delimiter, tabs, literal) in enumerate(pending):
            self.i += bool(n)  # the newline after the delimiter of the body before
            end, after = self._body_end(delimiter, tabs)
            body = self.line[self.i:end]
            self.i = after
            stage.bodies.append(body)
            if not literal:
                self._nested(lambda b=body, s=stage: _Parser(b, self.pipelines, self.depth, self.steps)._expanded(s, "", False))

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

    def _redirect(self, stage: Stage) -> None:
        if self.line.startswith(("<(", ">("), self.i):
            self._take(self.i + 1)
            return
        m = _REDIRECT.match(self.line, self.i)
        operator = m.group(1)
        if operator.startswith(">") or operator == "<>":
            stage.writes.append(re.sub(r"\\\r?\n", "", _WORD.match(self.line, m.end()).group(0)))
        elif operator != "<&":
            stage.reads_file = True
        self.out.append(operator)
        self.i += len(operator)
