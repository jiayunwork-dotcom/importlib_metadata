"""
Minimal PEP 508 requirement parsing for offline impact analysis.

:func:`importlib_metadata.diagnose.capture_impact` only needs the
distribution name of each ``Requires-Dist`` entry (version constraints
and requested extras are ignored) plus the set of entries whose
environment marker applies to the environment captured at scan time,
with ``extra`` bound to the empty string. Anything that cannot be
parsed raises ``ValueError``.

>>> parse_requirement('wheel >= 1.0')
('wheel', None)
>>> parse_requirement('pytest; extra == "test"')
('pytest', ('cmp', ('var', 'extra'), '==', ('str', 'test')))
>>> parse_requirement('???')
Traceback (most recent call last):
...
ValueError: invalid requirement declaration '???'
"""

from __future__ import annotations

import os
import platform
import re
import sys

__all__ = [
    'evaluate_marker',
    'marker_environment',
    'parse_marker',
    'parse_requirement',
]


_NAME = r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?'
_VERSION_CLAUSE = r'(?:===|~=|==|!=|<=|>=|<|>)\s*[^\s,;\]]+'
_HEAD_RE = re.compile(
    rf"""
    ^\s*(?P<name>{_NAME})\s*
    (?:\[(?P<extras>[^\]]*)\]\s*)?
    (?:
        (?P<spec>{_VERSION_CLAUSE}(?:\s*,\s*{_VERSION_CLAUSE})*)
        |@\s*(?P<url>\S+)
    )?
    \s*$
    """,
    re.VERBOSE,
)
_EXTRAS_RE = re.compile(rf'^\s*{_NAME}(?:\s*,\s*{_NAME})*\s*$')

_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<string>'[^']*'|"[^"]*")
        |(?P<op>===|~=|==|!=|<=|>=|<|>)
        |(?P<lparen>\()
        |(?P<rparen>\))
        |(?P<name>[A-Za-z_][A-Za-z0-9_]*)
    )
    """,
    re.VERBOSE,
)

_VERSION_RE = re.compile(
    r"""
    ^\s*
    v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:[._-]?(?P<pre>alpha|beta|preview|pre|rc|a|b|c)(?P<pre_n>\d+)?)?
    (?:\.post(?P<post>\d+)?)?
    (?:\.dev(?P<dev>\d+)?)?
    (?:\+[a-z0-9]+(?:[._-][a-z0-9]+)*)?
    \s*$
    """,
    re.VERBOSE | re.IGNORECASE,
)

_PRE_RANK = {
    'a': 0,
    'alpha': 0,
    'b': 1,
    'beta': 1,
    'rc': 2,
    'c': 2,
    'pre': 2,
    'preview': 2,
}

_VERSION_VARIABLES = frozenset([
    'implementation_version',
    'python_full_version',
    'python_version',
])

_KEYWORDS = ('and', 'or', 'not', 'in')


def marker_environment() -> dict[str, str]:
    """
    Snapshot the marker evaluation environment of the current
    interpreter, with ``extra`` bound to the empty string.
    """
    return {
        'implementation_name': (
            getattr(sys.implementation, 'name', None)
            or platform.python_implementation()
        ).lower(),
        'implementation_version': platform.python_version(),
        'os_name': os.name,
        'platform_machine': platform.machine(),
        'platform_release': platform.release(),
        'platform_system': platform.system(),
        'platform_version': platform.version(),
        'python_full_version': platform.python_version(),
        'platform_python_implementation': platform.python_implementation(),
        'python_version': '.'.join(platform.python_version_tuple()[:2]),
        'sys_platform': sys.platform,
        'extra': '',
    }


def parse_requirement(text: str):
    """
    Parse a ``Requires-Dist`` declaration into ``(name, marker)``.

    The distribution name is returned as written (not normalized) and
    the marker as an AST understood by :func:`evaluate_marker`, or
    ``None`` when the declaration carries no marker. Anything
    unparseable raises ``ValueError``.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f'invalid requirement declaration {text!r}')
    for match in re.finditer(';', text):
        name = _parse_head(text[: match.start()])
        if name is None:
            continue
        try:
            marker = parse_marker(text[match.start() + 1 :])
        except ValueError:
            continue
        return name, marker
    name = _parse_head(text)
    if name is None:
        raise ValueError(f'invalid requirement declaration {text!r}')
    return name, None


def _parse_head(head: str):
    match = _HEAD_RE.match(head)
    if not match:
        return None
    extras = match.group('extras')
    if extras is not None and not _EXTRAS_RE.match(extras):
        return None
    return match.group('name')


def parse_marker(text: str):
    """
    Parse a marker expression into an AST for :func:`evaluate_marker`.

    >>> parse_marker('python_version >= "2.7"')
    ('cmp', ('var', 'python_version'), '>=', ('str', '2.7'))
    >>> parse_marker('not a marker')
    Traceback (most recent call last):
    ...
    ValueError: unexpected keyword 'not' in marker
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f'invalid marker {text!r}')
    return _MarkerParser(_tokenize(text)).parse()


def _tokenize(text: str):
    tokens = []
    pos = 0
    while text[pos:].strip():
        match = _TOKEN_RE.match(text, pos)
        if match is None:
            raise ValueError(f'cannot parse marker near {text[pos:]!r}')
        pos = match.end()
        tokens.append((match.lastgroup, match.group().strip()))
    return tokens


class _MarkerParser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def next(self):
        token = self.peek()
        self.pos += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError('unexpected trailing marker content')
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() == ('name', 'or'):
            self.next()
            node = ('or', node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_atom()
        while self.peek() == ('name', 'and'):
            self.next()
            node = ('and', node, self.parse_atom())
        return node

    def parse_atom(self):
        kind, _ = self.peek()
        if kind == 'lparen':
            self.next()
            node = self.parse_or()
            kind, _ = self.next()
            if kind != 'rparen':
                raise ValueError('expected ) in marker')
            return node
        return self.parse_comparison()

    def parse_comparison(self):
        lhs = self.parse_operand()
        op = self.parse_operator()
        rhs = self.parse_operand()
        return ('cmp', lhs, op, rhs)

    def parse_operand(self):
        kind, value = self.next()
        if kind == 'string':
            return ('str', value[1:-1])
        if kind == 'name':
            if value in _KEYWORDS:
                raise ValueError(f'unexpected keyword {value!r} in marker')
            return ('var', value)
        raise ValueError('expected a marker variable or string')

    def parse_operator(self):
        kind, value = self.next()
        if kind == 'op':
            return value
        if kind == 'name' and value == 'in':
            return 'in'
        if kind == 'name' and value == 'not':
            if self.next() == ('name', 'in'):
                return 'not in'
        raise ValueError('expected a marker operator')


def evaluate_marker(node, environment: dict[str, str]) -> bool:
    """
    Evaluate a marker AST from :func:`parse_marker` against
    ``environment`` (see :func:`marker_environment`).

    >>> evaluate_marker(parse_marker('python_version >= "2.7"'), marker_environment())
    True
    >>> evaluate_marker(parse_marker("extra == 'test'"), marker_environment())
    False
    """
    kind = node[0]
    if kind == 'and':
        return evaluate_marker(node[1], environment) and evaluate_marker(
            node[2], environment
        )
    if kind == 'or':
        return evaluate_marker(node[1], environment) or evaluate_marker(
            node[2], environment
        )
    _, lhs, op, rhs = node
    lval, lversioned = _operand_value(lhs, environment)
    rval, rversioned = _operand_value(rhs, environment)
    return _compare(lval, op, rval, versioned=lversioned or rversioned)


def _operand_value(operand, environment):
    kind, value = operand
    if kind == 'str':
        return value, False
    if value not in environment:
        raise ValueError(f'unknown marker variable {value!r}')
    return environment[value], value in _VERSION_VARIABLES


def _compare(lhs: str, op: str, rhs: str, versioned: bool) -> bool:
    if op == 'in':
        return lhs in rhs
    if op == 'not in':
        return lhs not in rhs
    if op == '===':
        return lhs == rhs
    if versioned:
        try:
            lkey, rkey = _version_key(lhs), _version_key(rhs)
        except ValueError:
            pass
        else:
            return _apply_version_op(op, lkey, rkey)
    return _apply_string_op(op, lhs, rhs)


def _version_key(text: str):
    """
    Parse a version string into a comparable key (a PEP 440 subset).

    >>> _version_key('1.0') < _version_key('1.0.1')
    True
    >>> _version_key('1.0.dev1') < _version_key('1.0a1') < _version_key('1.0')
    True
    >>> _apply_version_op('==', _version_key('1.0'), _version_key('1.0.0'))
    True
    """
    match = _VERSION_RE.match(text)
    if match is None:
        raise ValueError(f'invalid version {text!r}')
    epoch = int(match.group('epoch') or 0)
    release = tuple(int(part) for part in match.group('release').split('.'))
    pre = match.group('pre')
    dev = match.group('dev')
    post = match.group('post')
    dev_key = (0, int(dev or 0)) if dev is not None else (1,)
    if pre is None:
        pre_key = (-1,) if dev is not None else (1,)
    else:
        pre_key = (0, _PRE_RANK[pre.lower()], int(match.group('pre_n') or 0))
    post_key = (0, int(post or 0)) if post is not None else (-1,)
    return epoch, release, pre_key, post_key, dev_key


def _aligned(lkey, rkey):
    length = max(len(lkey[1]), len(rkey[1]))

    def pad(key):
        epoch, release, pre, post, dev = key
        return epoch, release + (0,) * (length - len(release)), pre, post, dev

    return pad(lkey), pad(rkey)


def _apply_version_op(op: str, lkey, rkey) -> bool:
    lkey, rkey = _aligned(lkey, rkey)
    if op == '==':
        return lkey == rkey
    if op == '!=':
        return lkey != rkey
    if op == '~=':
        prefix = len(rkey[1]) - 1
        return lkey >= rkey and lkey[1][:prefix] == rkey[1][:prefix]
    return {
        '<': lkey < rkey,
        '<=': lkey <= rkey,
        '>': lkey > rkey,
        '>=': lkey >= rkey,
    }[op]


def _apply_string_op(op: str, lhs: str, rhs: str) -> bool:
    if op == '==':
        return lhs == rhs
    if op == '!=':
        return lhs != rhs
    if op == '~=':
        raise ValueError(f'cannot compare {lhs!r} ~= {rhs!r}')
    return {
        '<': lhs < rhs,
        '<=': lhs <= rhs,
        '>': lhs > rhs,
        '>=': lhs >= rhs,
    }[op]
