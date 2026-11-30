#!/usr/bin/env python3
"""Kiro PreToolUse hook (matcher: shell): block npm and npx on the host.

Rule (.kiro/steering/tech.md): host-side Node tooling uses pnpm only. A command is blocked
(exit 2, reason on stderr) when npm or npx is the command word of any part of it:

    npm i   |   cd x && npx tsc   |   FOO=1 sudo npm i   |   sh -c 'npm i'   |   $(npm bin)

Not blocked: mentions of npm as an argument or in a quoted string or heredoc, and
`airlock run -- npm ...` (npm inside the sandbox is the whole point of airlock).

This is a convention guard, not a security boundary, and it is best effort (it does not see
through xargs, find -exec, aliases or functions). If it cannot parse the command or hits an
internal error it lets the command through and says so on stdout, so a bug here can never
break the agent's shell tool.

Reads the PreToolUse event (JSON) on stdin and takes tool_input.command. If that key is
missing it checks every string in tool_input; if stdin is not JSON it checks stdin itself.
"""
import json
import os
import re
import shlex
import sys

BLOCKED = {"npm", "npx"}
WRAPPERS = {"sudo", "env", "command", "time", "exec", "nohup", "nice"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
SEPARATOR_CHARS = frozenset(";|&()\n")
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
HEREDOC = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
SHELL_C_FLAG = re.compile(r"-[A-Za-z]*c[A-Za-z]*")
MAX_DEPTH = 3

MESSAGE = (
    "Blocked: `{found}` must not run on the host in this repo (pnpm-only rule, .kiro/steering/tech.md).\n"
    "Use `pnpm ...`, and `pnpm dlx <package>` instead of npx. "
    "To run it inside the sandbox, use `airlock run -- {found} ...`."
)


class Unparseable(Exception):
    pass


def strip_heredocs(command):
    """Drop heredoc bodies: their text is data, not commands."""
    kept = []
    pending = []  # terminators of heredocs opened on earlier lines
    for line in command.replace("\\\n", " ").split("\n"):
        if pending:
            if line.strip() == pending[0]:
                pending.pop(0)
            continue
        kept.append(line)
        pending.extend(m.group(2) for m in HEREDOC.finditer(line))
    return "\n".join(kept)


def tokens(command):
    # An unquoted backtick starts or ends a command substitution, like "(" does.
    lex = shlex.shlex(command.replace("`", " ( "), posix=True, punctuation_chars=";|&()<>\n")
    lex.whitespace = " \t\r"  # newline is a command separator, not whitespace
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError as err:
        raise Unparseable(str(err))


def segments(toks):
    seg = []
    for tok in toks:
        if tok and all(c in SEPARATOR_CHARS for c in tok):
            if seg:
                yield seg
            seg = []
        else:
            seg.append(tok)
    if seg:
        yield seg


def blocked_in(command, depth=0):
    """Return "npm" or "npx" if the command would run one of them, else None."""
    for words in segments(tokens(strip_heredocs(command))):
        i = 0
        while i < len(words):
            word = words[i]
            if ASSIGNMENT.match(word) or word in KEYWORDS:
                i += 1
            elif os.path.basename(word) in WRAPPERS:
                wrapper = os.path.basename(word)
                i += 1
                if wrapper == "command" and i < len(words) and words[i] in ("-v", "-V"):
                    i = len(words)  # `command -v npm` only looks the name up
                while i < len(words) and words[i].startswith("-"):
                    i += 1
            else:
                break
        if i >= len(words):
            continue
        name = os.path.basename(words[i])
        if name in BLOCKED:
            return name
        if name in SHELLS and depth < MAX_DEPTH:
            rest = words[i + 1 :]
            for j, flag in enumerate(rest[:-1]):
                if SHELL_C_FLAG.fullmatch(flag):
                    found = blocked_in(rest[j + 1], depth + 1)
                    if found:
                        return found
                    break
    return None


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def command_strings(raw):
    try:
        data = json.loads(raw)
    except ValueError:
        return [raw]  # not JSON: treat stdin as the command itself
    if isinstance(data, str):
        return [data]
    if not isinstance(data, dict):
        return []
    tool_input = data.get("tool_input")
    if isinstance(tool_input, str):
        return [tool_input]
    if isinstance(tool_input, dict):
        command = tool_input.get("command")
        if isinstance(command, str):
            return [command]
        if isinstance(command, list) and command and all(isinstance(x, str) for x in command):
            return [" ".join(shlex.quote(x) for x in command)]
        return list(strings(tool_input))
    return []


def main():
    try:
        for command in command_strings(sys.stdin.read()):
            found = blocked_in(command)
            if found:
                print(MESSAGE.format(found=found), file=sys.stderr)
                return 2
    except Unparseable as err:
        print(f"pnpm guard: could not parse the command ({err}); it was not checked.")
    except Exception as err:  # a convention guard must never break the shell tool
        print(f"pnpm guard: internal error ({type(err).__name__}); the command was not checked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
