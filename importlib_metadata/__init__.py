"""
APIs exposing metadata from third-party Python packages.

This codebase is shared between importlib.metadata in the stdlib
and importlib_metadata in PyPI. See
https://github.com/python/importlib_metadata/wiki/Development-Methodology
for more detail.
"""

from __future__ import annotations

import abc
import base64
import binascii
import collections
import email
import functools
import hashlib
import hmac
import itertools
import operator
import os
import pathlib
import posixpath
import re
import stat
import sys
import textwrap
import threading
import types
from collections.abc import Iterable, Mapping
from contextlib import suppress
from importlib import import_module
from importlib.abc import MetaPathFinder
from itertools import starmap
from typing import Any

from . import _meta
from ._collections import FreezableDefaultDict, Pair
from ._compat import (
    NullFinder,
    install,
)
from ._functools import method_cache, noop, pass_none, passthrough
from ._itertools import always_iterable, bucket, unique_everseen
from ._meta import PackageMetadata, SimplePath
from ._typing import md_none
from .compat import py39, py311

__all__ = [
    'AuditReport',
    'Distribution',
    'DistributionFinder',
    'EntryPoint',
    'EntryPoints',
    'PackageMetadata',
    'PackageNotFoundError',
    'PluginRoster',
    'SimplePath',
    'audit_install',
    'distribution',
    'distributions',
    'entry_points',
    'files',
    'metadata',
    'packages_distributions',
    'requires',
    'version',
]

ROSTER_STATUS_READY = 'ready'
"""Exactly one declaration exists for the entry-point name in the group."""

ROSTER_STATUS_CONFLICT = 'conflict'
"""Two or more declarations exist for the entry-point name in the group."""


class PackageNotFoundError(ModuleNotFoundError):
    """The package was not found."""

    def __str__(self) -> str:
        return f"No package metadata was found for {self.name}"

    @property
    def name(self) -> str:  # type: ignore[override] # make readonly
        (name,) = self.args
        return name


class Sectioned:
    """
    A simple entry point config parser for performance

    >>> for item in Sectioned.read(Sectioned._sample):
    ...     print(item)
    Pair(name='sec1', value='# comments ignored')
    Pair(name='sec1', value='a = 1')
    Pair(name='sec1', value='b = 2')
    Pair(name='sec2', value='a = 2')

    >>> res = Sectioned.section_pairs(Sectioned._sample)
    >>> item = next(res)
    >>> item.name
    'sec1'
    >>> item.value
    Pair(name='a', value='1')
    >>> item = next(res)
    >>> item.value
    Pair(name='b', value='2')
    >>> item = next(res)
    >>> item.name
    'sec2'
    >>> item.value
    Pair(name='a', value='2')
    >>> list(res)
    []
    """

    _sample = textwrap.dedent(
        """
        [sec1]
        # comments ignored
        a = 1
        b = 2

        [sec2]
        a = 2
        """
    ).lstrip()

    @classmethod
    def section_pairs(cls, text):
        return (
            section._replace(value=Pair.parse(section.value))
            for section in cls.read(text, filter_=cls.valid)
            if section.name is not None
        )

    @staticmethod
    def read(text, filter_=None):
        lines = filter(filter_, map(str.strip, text.splitlines()))
        name = None
        for value in lines:
            section_match = value.startswith('[') and value.endswith(']')
            if section_match:
                name = value.strip('[]')
                continue
            yield Pair(name, value)

    @staticmethod
    def valid(line: str):
        return line and not line.startswith('#')


class _EntryPointMatch(types.SimpleNamespace):
    module: str
    attr: str
    extras: str


class EntryPoint:
    """An entry point as defined by Python packaging conventions.

    See `the packaging docs on entry points
    <https://packaging.python.org/specifications/entry-points/>`_
    for more information.

    >>> ep = EntryPoint(
    ...     name=None, group=None, value='package.module:attr [extra1, extra2]')
    >>> ep.module
    'package.module'
    >>> ep.attr
    'attr'
    >>> ep.extras
    ['extra1', 'extra2']

    If the value package or module are not valid identifiers, a
    ValueError is raised on access.

    >>> EntryPoint(name=None, group=None, value='invalid-name').module
    Traceback (most recent call last):
    ...
    ValueError: ('Invalid object reference...invalid-name...
    >>> EntryPoint(name=None, group=None, value='invalid-name').attr
    Traceback (most recent call last):
    ...
    ValueError: ('Invalid object reference...invalid-name...
    >>> EntryPoint(name=None, group=None, value='invalid-name').extras
    Traceback (most recent call last):
    ...
    ValueError: ('Invalid object reference...invalid-name...

    The same thing happens on construction.

    >>> EntryPoint(name=None, group=None, value='invalid-name')
    Traceback (most recent call last):
    ...
    ValueError: ('Invalid object reference...invalid-name...

    """

    pattern = re.compile(
        r'(?P<module>[\w.]+)\s*'
        r'(:\s*(?P<attr>[\w.]+)\s*)?'
        r'((?P<extras>\[.*\])\s*)?$'
    )
    """
    A regular expression describing the syntax for an entry point,
    which might look like:

        - module
        - package.module
        - package.module:attribute
        - package.module:object.attribute
        - package.module:attr [extra1, extra2]

    Other combinations are possible as well.

    The expression is lenient about whitespace around the ':',
    following the attr, and following any extras.
    """

    name: str
    value: str
    group: str

    dist: Distribution | None = None

    def __init__(self, name: str, value: str, group: str) -> None:
        vars(self).update(name=name, value=value, group=group)
        self.module

    def load(self) -> Any:
        """Load the entry point from its definition. If only a module
        is indicated by the value, return that module. Otherwise,
        return the named object.

        Entry points issued by a :class:`PluginRoster` carry an admission
        guard. Before any plugin module is imported the guard checks that
        this object's declaration is still the unique, unchanged one in the
        current roster table; otherwise :class:`RuntimeError` is raised and
        the plugin is never touched. A load that has already been admitted
        runs to completion even if a concurrent ``reload()`` swaps the
        table while the import is in progress.
        """
        guard = vars(self).get('_roster_guard')
        if guard is not None:
            guard.admit()
        module = import_module(self.module)
        attrs = filter(None, (self.attr or '').split('.'))
        return functools.reduce(getattr, attrs, module)

    @property
    def module(self) -> str:
        return self._match.module

    @property
    def attr(self) -> str:
        return self._match.attr

    @property
    def extras(self) -> list[str]:
        return re.findall(r'\w+', self._match.extras or '')

    @functools.cached_property
    def _match(self) -> _EntryPointMatch:
        match = self.pattern.match(self.value)
        if not match:
            raise ValueError(
                'Invalid object reference. '
                'See https://packaging.python.org'
                '/en/latest/specifications/entry-points/#data-model',
                self.value,
            )
        return _EntryPointMatch(**match.groupdict())

    def _for(self, dist):
        vars(self).update(dist=dist)
        return self

    def matches(self, **params):
        """
        EntryPoint matches the given parameters.

        >>> ep = EntryPoint(group='foo', name='bar', value='bing:bong [extra1, extra2]')
        >>> ep.matches(group='foo')
        True
        >>> ep.matches(name='bar', value='bing:bong [extra1, extra2]')
        True
        >>> ep.matches(group='foo', name='other')
        False
        >>> ep.matches()
        True
        >>> ep.matches(extras=['extra1', 'extra2'])
        True
        >>> ep.matches(module='bing')
        True
        >>> ep.matches(attr='bong')
        True
        """
        self._disallow_dist(params)
        attrs = (getattr(self, param) for param in params)
        return all(map(operator.eq, params.values(), attrs))

    @staticmethod
    def _disallow_dist(params):
        """
        Querying by dist is not allowed (dist objects are not comparable).
        >>> EntryPoint(name='fan', value='fav', group='fag').matches(dist='foo')
        Traceback (most recent call last):
        ...
        ValueError: "dist" is not suitable for matching...
        """
        if "dist" in params:
            raise ValueError(
                '"dist" is not suitable for matching. '
                "Instead, use Distribution.entry_points.select() on a "
                "located distribution."
            )

    def _key(self):
        return self.name, self.value, self.group

    def __lt__(self, other):
        return self._key() < other._key()

    def __eq__(self, other):
        return self._key() == other._key()

    def __setattr__(self, name, value):
        raise AttributeError("EntryPoint objects are immutable.")

    def __repr__(self):
        return (
            f'EntryPoint(name={self.name!r}, value={self.value!r}, '
            f'group={self.group!r})'
        )

    def __hash__(self) -> int:
        return hash(self._key())


class EntryPoints(tuple):
    """
    An immutable collection of selectable EntryPoint objects.
    """

    __slots__ = ()

    def __getitem__(self, name: str) -> EntryPoint:  # type: ignore[override] # Work with str instead of int
        """
        Get the EntryPoint in self matching name.
        """
        try:
            return next(iter(self.select(name=name)))
        except StopIteration:
            raise KeyError(name)

    def __repr__(self):
        """
        Repr with classname and tuple constructor to
        signal that we deviate from regular tuple behavior.
        """
        return '%s(%r)' % (self.__class__.__name__, tuple(self))

    def select(self, **params) -> EntryPoints:
        """
        Select entry points from self that match the
        given parameters (typically group and/or name).
        """
        return EntryPoints(ep for ep in self if py39.ep_matches(ep, **params))

    @property
    def names(self) -> set[str]:
        """
        Return the set of all names of all entry points.
        """
        return {ep.name for ep in self}

    @property
    def groups(self) -> set[str]:
        """
        Return the set of all groups of all entry points.
        """
        return {ep.group for ep in self}

    @classmethod
    def _from_text_for(cls, text, dist):
        return cls(ep._for(dist) for ep in cls._from_text(text))

    @staticmethod
    def _from_text(text):
        return (
            EntryPoint(name=item.value.name, value=item.value.value, group=item.name)
            for item in Sectioned.section_pairs(text or '')
        )


# ---------------------------------------------------------------------------
# Plugin rosters: a reloadable, bounded view of one entry-point group
# ---------------------------------------------------------------------------

_ROSTER_DIST_INFO_SUFFIX = '.dist-info'


class _RosterToken:
    """Identity of one continuous lineage of a ready roster declaration.

    A token is carried from one committed table to the next only while the
    named entry stays unique (exactly one declaration) and its provenance --
    the absolute metadata-directory path, the distribution version and the
    declared value -- is unchanged. Any failed continuity ends the lineage
    forever: entry-point objects issued before the break keep their old
    token and are rejected by ``EntryPoint.load`` even if an identical
    declaration reappears in a later table.
    """

    __slots__ = ()


class _RosterClaim:
    """One declaration of an entry-point name found while scanning."""

    __slots__ = ('info_dir', 'name', 'token', 'value', 'version')

    def __init__(
        self, *, name: str, value: str, info_dir: pathlib.Path, version: str | None
    ):
        self.name = name
        self.value = value
        self.info_dir = info_dir
        self.version = version
        self.token = _RosterToken()

    def same_provenance(self, other: _RosterClaim) -> bool:
        """Whether two declarations describe the same installed artifact."""
        return (
            self.info_dir == other.info_dir
            and self.version == other.version
            and self.value == other.value
        )


class _RosterState:
    """An immutable, fully scanned roster table for one group."""

    __slots__ = ('declarations', 'group', 'paths', 'status')

    def __init__(
        self,
        group: str,
        paths: tuple[pathlib.Path, ...],
        declarations: dict[str, list[_RosterClaim]],
    ) -> None:
        self.group = group
        self.paths = paths
        self.declarations = declarations
        self.status: dict[str, str] = {
            name: (ROSTER_STATUS_READY if len(claims) == 1 else ROSTER_STATUS_CONFLICT)
            for name, claims in declarations.items()
        }


class _RosterEntryGuard:
    """Per-``EntryPoint`` admission handle bound to one roster lineage."""

    __slots__ = ('roster', 'name', 'token')

    def __init__(self, roster: PluginRoster, claim: _RosterClaim) -> None:
        self.roster = roster
        self.name = claim.name
        self.token = claim.token

    def admit(self) -> None:
        """Serialize this load admission against roster reloads and queries."""
        self.roster._admit_guard(self)


def _read_roster_dist_version(info_dir: pathlib.Path, directory: str) -> str | None:
    """Read the ``Version`` header of a ``.dist-info`` directory.

    The version is part of the provenance compared across reloads. A missing
    ``METADATA`` or ``Version`` header is reported as ``None`` rather than
    failing the scan: the entry-point declarations are the roster's required
    input. An unreadable metadata file is a read error and raises
    :class:`ValueError`.
    """
    metadata_file = info_dir / 'METADATA'
    try:
        text = metadata_file.read_text(encoding='utf-8')
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f'Cannot read METADATA in {directory!r}: {exc}') from exc
    version = email.message_from_string(text)['Version']
    if version is None:
        return None
    version = version.strip()
    return version or None


class PluginRoster:
    """A reloadable roster of the entry points in one group on fixed paths.

    ``PluginRoster(paths, *, group)`` reads the roster once at construction:
    ``paths`` is a non-empty sequence of directories, resolved to pairwise
    distinct absolute paths. Each directory's direct ``*.dist-info``
    children are scanned for ``entry_points.txt`` using the same entry-point
    syntax as :func:`entry_points`. Declarations belonging to ``group`` are
    counted by entry name:

    - exactly one declaration records the name as ``ready``;
    - two or more declarations record it as ``conflict`` -- duplicates count
      even when the distribution and the declared value are identical.

    :meth:`status` returns an independent ``{name: 'ready' | 'conflict'}``
    mapping. :meth:`reload` re-reads the same group from the same resolved
    directories and atomically swaps the table; a failed reload raises
    :class:`ValueError` and leaves the previous table and the validity of
    every previously issued entry point intact.

    Only ``ready`` names are exposed through ``entry_points(roster=...)``.
    After a successful swap, an old :class:`EntryPoint` remains loadable only
    when its name is still uniquely declared and its metadata-directory
    absolute path, distribution version and declared value are all
    unchanged; every other old object is invalidated immediately and stays
    invalid even if the same declaration returns later.

    Construction, reload, status queries and entry-point queries never
    import a plugin. Reloads, queries and ``EntryPoint.load`` admissions are
    serialized by one lock so they have a linearizable real-time order; a
    load already admitted runs without holding the lock and a reload never
    waits for plugin execution.
    """

    def __init__(self, paths: Iterable[str | os.PathLike[str]], *, group: str) -> None:
        if not isinstance(group, str):
            raise TypeError('group must be a string')
        self._group = group
        self._paths = self._resolve_paths(paths)
        self._lock = threading.RLock()
        self._state = self._scan()

    @property
    def group(self) -> str:
        """The entry-point group this roster is bound to."""
        return self._group

    @property
    def paths(self) -> tuple[pathlib.Path, ...]:
        """The pairwise distinct resolved absolute directories scanned."""
        return self._paths

    @staticmethod
    def _resolve_paths(
        paths: Iterable[str | os.PathLike[str]],
    ) -> tuple[pathlib.Path, ...]:
        if isinstance(paths, (str, bytes, os.PathLike)) or not isinstance(
            paths, Iterable
        ):
            raise ValueError('paths must be a non-empty sequence of directories')
        try:
            raw_paths = list(paths)
        except TypeError as exc:
            raise ValueError('paths must be a sequence of directories') from exc
        if not raw_paths:
            raise ValueError('paths must contain at least one directory')
        resolved: list[pathlib.Path] = []
        seen: set[pathlib.Path] = set()
        for raw in raw_paths:
            if not isinstance(raw, (str, os.PathLike)) or isinstance(raw, bytes):
                raise ValueError(
                    f'Invalid roster path {raw!r}: expected a directory path'
                )
            directory = pathlib.Path(raw)
            if not directory.is_dir():
                raise ValueError(f'Roster path is not an existing directory: {raw!r}')
            absolute = directory.resolve()
            if absolute in seen:
                raise ValueError(
                    f'Roster paths must be distinct after resolution; '
                    f'{raw!r} resolves to {absolute}'
                )
            seen.add(absolute)
            resolved.append(absolute)
        return tuple(resolved)

    def _scan(self) -> _RosterState:
        """Scan the fixed directories into a fresh, unpublished state."""
        declarations: dict[str, list[_RosterClaim]] = {}
        for root in self._paths:
            for claim in self._scan_root(root):
                declarations.setdefault(claim.name, []).append(claim)
        return _RosterState(self._group, self._paths, declarations)

    def _scan_root(self, root: pathlib.Path) -> list[_RosterClaim]:
        try:
            children = os.listdir(root)
        except OSError as exc:
            raise ValueError(f'Cannot list roster directory {root}: {exc}') from exc
        claims: list[_RosterClaim] = []
        # Sorting makes declaration order deterministic across filesystems.
        for child in sorted(children):
            if not child.endswith(_ROSTER_DIST_INFO_SUFFIX):
                continue
            info_dir = root / child
            if not info_dir.is_dir():
                continue
            claims.extend(self._scan_dist_info(info_dir, child))
        return claims

    def _scan_dist_info(
        self, info_dir: pathlib.Path, directory: str
    ) -> list[_RosterClaim]:
        entries_file = info_dir / 'entry_points.txt'
        try:
            text = entries_file.read_text(encoding='utf-8')
        except FileNotFoundError:
            # A .dist-info without entry_points.txt declares nothing.
            return []
        except OSError as exc:
            raise ValueError(f'Cannot read {entries_file}: {exc}') from exc
        version = _read_roster_dist_version(info_dir, directory)
        # Reuse the exact historical parser and its syntax validation. Force
        # consumption so every declaration (including those in other
        # sections) is parsed; normalize parser failures to ValueError.
        try:
            parsed_entries = list(EntryPoints._from_text(text))
        except (ValueError, TypeError) as exc:
            raise ValueError(
                f'Cannot parse entry_points.txt in {directory!r}: {exc}'
            ) from exc
        info_path = info_dir.resolve()
        return [
            _RosterClaim(
                name=ep.name,
                value=ep.value,
                info_dir=info_path,
                version=version,
            )
            for ep in parsed_entries
            if ep.group == self._group
        ]

    def status(self) -> dict[str, str]:
        """Return an independent ``{entry name: 'ready' | 'conflict'}`` dict."""
        with self._lock:
            return dict(self._state.status)

    def reload(self) -> None:
        """Re-read the same group from the same resolved directories.

        The new table is fully scanned before the committed table is touched.
        If scanning or parsing fails, :class:`ValueError` propagates and the
        previous roster table -- and therefore the validity of entry-point
        objects already handed out -- remains in force.
        """
        new_state = self._scan()
        with self._lock:
            self._commit(new_state)

    def _commit(self, new_state: _RosterState) -> None:
        """Atomically publish ``new_state`` and continue carried lineages."""
        old_state = self._state
        old_ready = {
            name: claims[0]
            for name, claims in old_state.declarations.items()
            if len(claims) == 1
        }
        for name, claims in new_state.declarations.items():
            if len(claims) != 1:
                # Conflict names have no current admission token.
                continue
            new_claim = claims[0]
            old_claim = old_ready.get(name)
            if old_claim is not None and old_claim.same_provenance(new_claim):
                # Keep the old lineage token so previously issued objects
                # for this unchanged declaration remain admissible.
                new_claim.token = old_claim.token
            # Otherwise the fresh token breaks every old object's lineage.
        self._state = new_state

    def _admit_guard(self, guard: _RosterEntryGuard) -> None:
        """Linearizable load-admission decision for one entry-point object."""
        with self._lock:
            claims = self._state.declarations.get(guard.name)
            current = claims[0] if claims is not None and len(claims) == 1 else None
            if current is None or current.token is not guard.token:
                raise RuntimeError(
                    f'Entry point {guard.name!r} in group {self._group!r} '
                    'is no longer a unique, unchanged declaration in the '
                    'current plugin roster'
                )

    def _entry_points(self, **filters: Any) -> EntryPoints:
        """Build guarded EntryPoints for the ready names, then filter as usual."""
        with self._lock:
            state = self._state
            eps: list[EntryPoint] = []
            for name, claims in state.declarations.items():
                if len(claims) != 1:
                    # Conflict names are never exposed as ready entry points.
                    continue
                claim = claims[0]
                ep = EntryPoint(name=claim.name, value=claim.value, group=state.group)
                # Attach a located distribution for metadata consumers; this
                # performs no import and no additional scan.
                ep._for(PathDistribution(claim.info_dir))
                vars(ep).update(_roster_guard=_RosterEntryGuard(self, claim))
                eps.append(ep)
        return EntryPoints(eps).select(**filters)


class PackagePath(pathlib.PurePosixPath):
    """A reference to a path in a package"""

    hash: FileHash | None
    size: int | None
    dist: Distribution

    def read_text(self, encoding: str = 'utf-8') -> str:
        return self.locate().read_text(encoding=encoding)

    def read_binary(self) -> bytes:
        return self.locate().read_bytes()

    def locate(self) -> SimplePath:
        """Return a path-like object for this path"""
        return self.dist.locate_file(self)


class FileHash:
    def __init__(self, spec: str) -> None:
        self.mode, _, self.value = spec.partition('=')

    def __repr__(self) -> str:
        return f'<FileHash mode: {self.mode} value: {self.value}>'


class Distribution(metaclass=abc.ABCMeta):
    """
    An abstract Python distribution package.

    Custom providers may derive from this class and define
    the abstract methods to provide a concrete implementation
    for their environment. Some providers may opt to override
    the default implementation of some properties to bypass
    the file-reading mechanism.
    """

    @abc.abstractmethod
    def read_text(self, filename) -> str | None:
        """Attempt to load metadata file given by the name.

        Python distribution metadata is organized by blobs of text
        typically represented as "files" in the metadata directory
        (e.g. package-1.0.dist-info). These files include things
        like:

        - METADATA: The distribution metadata including fields
          like Name and Version and Description.
        - entry_points.txt: A series of entry points as defined in
          `the entry points spec <https://packaging.python.org/en/latest/specifications/entry-points/#file-format>`_.
        - RECORD: A record of files according to
          `this recording spec <https://packaging.python.org/en/latest/specifications/recording-installed-packages/#the-record-file>`_.

        A package may provide any set of files, including those
        not listed here or none at all.

        :param filename: The name of the file in the distribution info.
        :return: The text if found, otherwise None.
        """

    @abc.abstractmethod
    def locate_file(self, path: str | os.PathLike[str]) -> SimplePath:
        """
        Given a path to a file in this distribution, return a SimplePath
        to it.

        This method is used by callers of ``Distribution.files()`` to
        locate files within the distribution. If it's possible for a
        Distribution to represent files in the distribution as
        ``SimplePath`` objects, it should implement this method
        to resolve such objects.

        Some Distribution providers may elect not to resolve SimplePath
        objects within the distribution by raising a
        NotImplementedError, but consumers of such a Distribution would
        be unable to invoke ``Distribution.files()``.
        """

    @classmethod
    def from_name(cls, name: str) -> Distribution:
        """Return the Distribution for the given package name.

        :param name: The name of the distribution package to search for.
        :return: The Distribution instance (or subclass thereof) for the named
            package, if found.
        :raises PackageNotFoundError: When the named package's distribution
            metadata cannot be found.
        :raises ValueError: When an invalid value is supplied for name.
        """
        if not name:
            raise ValueError("A distribution name is required.")
        try:
            return next(iter(cls._prefer_valid(cls.discover(name=name))))
        except StopIteration:
            raise PackageNotFoundError(name)

    @classmethod
    def discover(
        cls, *, context: DistributionFinder.Context | None = None, **kwargs
    ) -> Iterable[Distribution]:
        """Return an iterable of Distribution objects for all packages.

        Pass a ``context`` or pass keyword arguments for constructing
        a context.

        :context: A ``DistributionFinder.Context`` object.
        :return: Iterable of Distribution objects for packages matching
          the context.
        """
        if context and kwargs:
            raise ValueError("cannot accept context and kwargs")
        context = context or DistributionFinder.Context(**kwargs)
        return itertools.chain.from_iterable(
            resolver(context) for resolver in cls._discover_resolvers()
        )

    @staticmethod
    def _prefer_valid(dists: Iterable[Distribution]) -> Iterable[Distribution]:
        """
        Prefer (move to the front) distributions that have metadata.

        Ref python/importlib_resources#489.
        """
        buckets = bucket(dists, lambda dist: bool(dist.metadata))
        return itertools.chain(buckets[True], buckets[False])

    @staticmethod
    def at(path: str | os.PathLike[str]) -> Distribution:
        """Return a Distribution for the indicated metadata path.

        :param path: a string or path-like object
        :return: a concrete Distribution instance for the path
        """
        return PathDistribution(pathlib.Path(path))

    @staticmethod
    def _discover_resolvers():
        """Search the meta_path for resolvers (MetadataPathFinders)."""
        declared = (
            getattr(finder, 'find_distributions', None) for finder in sys.meta_path
        )
        return filter(None, declared)

    @property
    def metadata(self) -> _meta.PackageMetadata | None:
        """Return the parsed metadata for this Distribution.

        The returned object will have keys that name the various bits of
        metadata per the
        `Core metadata specifications <https://packaging.python.org/en/latest/specifications/core-metadata/#core-metadata>`_.

        Custom providers may provide the METADATA file or override this
        property.
        """

        text = (
            self.read_text('METADATA')
            or self.read_text('PKG-INFO')
            # This last clause is here to support old egg-info files.  Its
            # effect is to just end up using the PathDistribution's self._path
            # (which points to the egg-info file) attribute unchanged.
            or self.read_text('')
        )
        return self._assemble_message(text)

    @staticmethod
    @pass_none
    def _assemble_message(text: str) -> _meta.PackageMetadata:
        # deferred for performance (python/cpython#109829)
        from . import _adapters

        return _adapters.Message(email.message_from_string(text))

    @property
    def name(self) -> str:
        """Return the 'Name' metadata for the distribution package."""
        return md_none(self.metadata)['Name']

    @property
    def _normalized_name(self):
        """Return a normalized version of the name."""
        return Prepared.normalize(self.name)

    @property
    def version(self) -> str:
        """Return the 'Version' metadata for the distribution package."""
        return md_none(self.metadata)['Version']

    @property
    def entry_points(self) -> EntryPoints:
        """
        Return EntryPoints for this distribution.

        Custom providers may provide the ``entry_points.txt`` file
        or override this property.
        """
        return EntryPoints._from_text_for(self.read_text('entry_points.txt'), self)

    @property
    def files(self) -> list[PackagePath] | None:
        """Files in this distribution.

        :return: List of PackagePath for this distribution or None

        Result is `None` if the metadata file that enumerates files
        (i.e. RECORD for dist-info, or installed-files.txt or
        SOURCES.txt for egg-info) is missing.
        Result may be empty if the metadata exists but is empty.

        Custom providers are recommended to provide a "RECORD" file (in
        ``read_text``) or override this property to allow for callers to be
        able to resolve filenames provided by the package.
        """

        def make_file(name, hash=None, size_str=None):
            result = PackagePath(name)
            result.hash = FileHash(hash) if hash else None
            result.size = int(size_str) if size_str else None
            result.dist = self
            return result

        @pass_none
        def make_files(lines):
            # Delay csv import, since Distribution.files is not as widely used
            # as other parts of importlib.metadata
            import csv

            return starmap(make_file, csv.reader(lines))

        @pass_none
        def skip_missing_files(package_paths):
            return list(filter(lambda path: path.locate().exists(), package_paths))

        return skip_missing_files(
            make_files(
                self._read_files_distinfo()
                or self._read_files_egginfo_installed()
                or self._read_files_egginfo_sources()
            )
        )

    def _read_files_distinfo(self):
        """
        Read the lines of RECORD.
        """
        text = self.read_text('RECORD')
        return text and text.splitlines()

    def _read_files_egginfo_installed(self):
        """
        Read installed-files.txt and return lines in a similar
        CSV-parsable format as RECORD: each file must be placed
        relative to the site-packages directory and must also be
        quoted (since file names can contain literal commas).

        This file is written when the package is installed by pip,
        but it might not be written for other installation methods.
        Assume the file is accurate if it exists.
        """
        text = self.read_text('installed-files.txt')
        # Prepend the .egg-info/ subdir to the lines in this file.
        # But this subdir is only available from PathDistribution's
        # self._path.
        subdir = getattr(self, '_path', None)
        if not text or not subdir:
            return

        paths = (
            py311.relative_fix((subdir / name).resolve())
            .relative_to(self.locate_file('').resolve(), walk_up=True)
            .as_posix()
            for name in text.splitlines()
        )
        return map('"{}"'.format, paths)

    def _read_files_egginfo_sources(self):
        """
        Read SOURCES.txt and return lines in a similar CSV-parsable
        format as RECORD: each file name must be quoted (since it
        might contain literal commas).

        Note that SOURCES.txt is not a reliable source for what
        files are installed by a package. This file is generated
        for a source archive, and the files that are present
        there (e.g. setup.py) may not correctly reflect the files
        that are present after the package has been installed.
        """
        text = self.read_text('SOURCES.txt')
        return text and map('"{}"'.format, text.splitlines())

    @property
    def requires(self) -> list[str] | None:
        """Generated requirements specified for this Distribution"""
        reqs = self._read_dist_info_reqs() or self._read_egg_info_reqs()
        return reqs and list(reqs)

    def _read_dist_info_reqs(self):
        return self.metadata.get_all('Requires-Dist')

    def _read_egg_info_reqs(self):
        source = self.read_text('requires.txt')
        return pass_none(self._deps_from_requires_text)(source)

    @classmethod
    def _deps_from_requires_text(cls, source):
        return cls._convert_egg_info_reqs_to_simple_reqs(Sectioned.read(source))

    @staticmethod
    def _convert_egg_info_reqs_to_simple_reqs(sections):
        """
        Historically, setuptools would solicit and store 'extra'
        requirements, including those with environment markers,
        in separate sections. More modern tools expect each
        dependency to be defined separately, with any relevant
        extras and environment markers attached directly to that
        requirement. This method converts the former to the
        latter. See _test_deps_from_requires_text for an example.
        """

        def make_condition(name):
            return name and f'extra == "{name}"'

        def quoted_marker(section):
            section = section or ''
            extra, sep, markers = section.partition(':')
            if extra and markers:
                markers = f'({markers})'
            conditions = list(filter(None, [markers, make_condition(extra)]))
            return '; ' + ' and '.join(conditions) if conditions else ''

        def url_req_space(req):
            """
            PEP 508 requires a space between the url_spec and the quoted_marker.
            Ref python/importlib_metadata#357.
            """
            # '@' is uniquely indicative of a url_req.
            return ' ' * ('@' in req)

        for section in sections:
            space = url_req_space(section.value)
            yield section.value + space + quoted_marker(section.name)

    @property
    def origin(self):
        return self._load_json('direct_url.json')

    def _load_json(self, filename):
        # Deferred for performance (python/importlib_metadata#503)
        import json

        return pass_none(json.loads)(
            self.read_text(filename),
            object_hook=lambda data: types.SimpleNamespace(**data),
        )


class DistributionFinder(MetaPathFinder):
    """
    A MetaPathFinder capable of discovering installed distributions.

    Custom providers should implement this interface in order to
    supply metadata.
    """

    class Context:
        """
        Keyword arguments presented by the caller to
        ``distributions()`` or ``Distribution.discover()``
        to narrow the scope of a search for distributions
        in all DistributionFinders.

        Each DistributionFinder may expect any parameters
        and should attempt to honor the canonical
        parameters defined below when appropriate.

        This mechanism gives a custom provider a means to
        solicit additional details from the caller beyond
        "name" and "path" when searching distributions.
        For example, imagine a provider that exposes suites
        of packages in either a "public" or "private" ``realm``.
        A caller may wish to query only for distributions in
        a particular realm and could call
        ``distributions(realm="private")`` to signal to the
        custom provider to only include distributions from that
        realm.
        """

        name = None
        """
        Specific name for which a distribution finder should match.
        A name of ``None`` matches all distributions.
        """

        def __init__(self, **kwargs):
            vars(self).update(kwargs)

        @property
        def path(self) -> list[str]:
            """
            The sequence of directory path that a distribution finder
            should search.

            Typically refers to Python installed package paths such as
            "site-packages" directories and defaults to ``sys.path``.
            """
            return vars(self).get('path', sys.path)

    @abc.abstractmethod
    def find_distributions(self, context=Context()) -> Iterable[Distribution]:
        """
        Find distributions.

        Return an iterable of all Distribution instances capable of
        loading the metadata for packages matching the ``context``,
        a DistributionFinder.Context instance.
        """


@passthrough
def _clear_after_fork(cached):
    """Ensure ``func`` clears cached state after ``fork`` when supported.

    ``FastPath`` caches zip-backed ``pathlib.Path`` objects that retain a
    reference to the parent's open ``ZipFile`` handle. Re-using a cached
    instance in a forked child can therefore resurrect invalid file pointers
    and trigger ``BadZipFile``/``OSError`` failures (python/importlib_metadata#520).
    Registering ``cache_clear`` with ``os.register_at_fork`` keeps each process
    on its own cache.
    """
    getattr(os, 'register_at_fork', noop)(after_in_child=cached.cache_clear)


class FastPath:
    """
    Micro-optimized class for searching a root for children.

    Root is a path on the file system that may contain metadata
    directories either as natural directories or within a zip file.

    >>> FastPath('').children()
    ['...']

    FastPath objects are cached and recycled for any given root.

    >>> FastPath('foobar') is FastPath('foobar')
    True
    """

    @_clear_after_fork  # type: ignore[misc]
    @functools.lru_cache()
    def __new__(cls, root):
        return super().__new__(cls)

    def __init__(self, root):
        self.root = root

    def joinpath(self, child):
        return pathlib.Path(self.root, child)

    def children(self):
        with suppress(Exception):
            return os.listdir(self.root or '.')
        with suppress(Exception):
            return self.zip_children()
        return []

    def zip_children(self):
        # deferred for performance (python/importlib_metadata#502)
        from zipp.compat.overlay import zipfile

        zip_path = zipfile.Path(self.root)
        names = zip_path.root.namelist()
        self.joinpath = zip_path.joinpath

        return dict.fromkeys(child.split(posixpath.sep, 1)[0] for child in names)

    def search(self, name):
        return self.lookup(self.mtime).search(name)

    @property
    def mtime(self):
        with suppress(OSError):
            return os.stat(self.root).st_mtime
        self.lookup.cache_clear()

    @method_cache
    def lookup(self, mtime):
        return Lookup(self)


class Lookup:
    """
    A micro-optimized class for searching a (fast) path for metadata.
    """

    def __init__(self, path: FastPath):
        """
        Calculate all of the children representing metadata.

        From the children in the path, calculate early all of the
        children that appear to represent metadata (infos) or legacy
        metadata (eggs).
        """

        base = os.path.basename(path.root).lower()
        base_is_egg = base.endswith(".egg")
        self.infos = FreezableDefaultDict(list)
        self.eggs = FreezableDefaultDict(list)

        for child in path.children():
            low = child.lower()
            if low.endswith((".dist-info", ".egg-info")):
                # rpartition is faster than splitext and suitable for this purpose.
                name = low.rpartition(".")[0].partition("-")[0]
                normalized = Prepared.normalize(name)
                self.infos[normalized].append(path.joinpath(child))
            elif base_is_egg and low == "egg-info":
                name = base.rpartition(".")[0].partition("-")[0]
                legacy_normalized = Prepared.legacy_normalize(name)
                self.eggs[legacy_normalized].append(path.joinpath(child))

        self.infos.freeze()
        self.eggs.freeze()

    def search(self, prepared: Prepared):
        """
        Yield all infos and eggs matching the Prepared query.
        """
        infos = (
            self.infos[prepared.normalized]
            if prepared
            else itertools.chain.from_iterable(self.infos.values())
        )
        eggs = (
            self.eggs[prepared.legacy_normalized]
            if prepared
            else itertools.chain.from_iterable(self.eggs.values())
        )
        return itertools.chain(infos, eggs)


class Prepared:
    """
    A prepared search query for metadata on a possibly-named package.

    Pre-calculates the normalization to prevent repeated operations.

    >>> none = Prepared(None)
    >>> none.normalized
    >>> none.legacy_normalized
    >>> bool(none)
    False
    >>> sample = Prepared('Sample__Pkg-name.foo')
    >>> sample.normalized
    'sample_pkg_name_foo'
    >>> sample.legacy_normalized
    'sample__pkg_name.foo'
    >>> bool(sample)
    True
    """

    normalized = None
    legacy_normalized = None

    def __init__(self, name: str | None):
        self.name = name
        if name is None:
            return
        self.normalized = self.normalize(name)
        self.legacy_normalized = self.legacy_normalize(name)

    @staticmethod
    def normalize(name):
        """
        PEP 503 normalization plus dashes as underscores.
        """
        return re.sub(r"[-_.]+", "-", name).lower().replace('-', '_')

    @staticmethod
    def legacy_normalize(name):
        """
        Normalize the package name as found in the convention in
        older packaging tools versions and specs.
        """
        return name.lower().replace('-', '_')

    def __bool__(self):
        return bool(self.name)


@install
class MetadataPathFinder(NullFinder, DistributionFinder):
    """A degenerate finder for distribution packages on the file system.

    This finder supplies only a find_distributions() method for versions
    of Python that do not have a PathFinder find_distributions().
    """

    @classmethod
    def find_distributions(
        cls, context=DistributionFinder.Context()
    ) -> Iterable[PathDistribution]:
        """
        Find distributions.

        Return an iterable of all Distribution instances capable of
        loading the metadata for packages matching ``context.name``
        (or all names if ``None`` indicated) along the paths in the list
        of directories ``context.path``.
        """
        found = cls._search_paths(context.name, context.path)
        return map(PathDistribution, found)

    @classmethod
    def _search_paths(cls, name, paths):
        """Find metadata directories in paths heuristically."""
        prepared = Prepared(name)
        return itertools.chain.from_iterable(
            path.search(prepared) for path in map(FastPath, paths)
        )

    @classmethod
    def invalidate_caches(cls) -> None:
        FastPath.__new__.cache_clear()


class PathDistribution(Distribution):
    def __init__(self, path: SimplePath) -> None:
        """Construct a distribution.

        :param path: SimplePath indicating the metadata directory.
        """
        self._path = path

    def read_text(self, filename: str | os.PathLike[str]) -> str | None:
        with suppress(
            FileNotFoundError,
            IsADirectoryError,
            KeyError,
            NotADirectoryError,
            PermissionError,
        ):
            return self._path.joinpath(filename).read_text(encoding='utf-8')

        return None

    read_text.__doc__ = Distribution.read_text.__doc__

    def locate_file(self, path: str | os.PathLike[str]) -> SimplePath:
        return self._path.parent / path

    @property
    def _normalized_name(self):
        """
        Performance optimization: where possible, resolve the
        normalized name from the file system path.
        """
        stem = os.path.basename(str(self._path))
        return (
            pass_none(Prepared.normalize)(self._name_from_stem(stem))
            or super()._normalized_name
        )

    @staticmethod
    def _name_from_stem(stem):
        """
        >>> PathDistribution._name_from_stem('foo-3.0.egg-info')
        'foo'
        >>> PathDistribution._name_from_stem('CherryPy-3.0.dist-info')
        'CherryPy'
        >>> PathDistribution._name_from_stem('face.egg-info')
        'face'
        >>> PathDistribution._name_from_stem('foo.bar')
        """
        filename, ext = os.path.splitext(stem)
        if ext not in ('.dist-info', '.egg-info'):
            return
        name, sep, rest = filename.partition('-')
        return name


def distribution(distribution_name: str) -> Distribution:
    """Get the ``Distribution`` instance for the named package.

    :param distribution_name: The name of the distribution package as a string.
    :return: A ``Distribution`` instance (or subclass thereof).
    """
    return Distribution.from_name(distribution_name)


def distributions(**kwargs) -> Iterable[Distribution]:
    """Get all ``Distribution`` instances in the current environment.

    :return: An iterable of ``Distribution`` instances.
    """
    return Distribution.discover(**kwargs)


def metadata(distribution_name: str) -> _meta.PackageMetadata | None:
    """Get the metadata for the named package.

    :param distribution_name: The name of the distribution package to query.
    :return: A PackageMetadata containing the parsed metadata.
    """
    return Distribution.from_name(distribution_name).metadata


def version(distribution_name: str) -> str:
    """Get the version string for the named package.

    :param distribution_name: The name of the distribution package to query.
    :return: The version string for the package as defined in the package's
        "Version" metadata key.
    """
    return distribution(distribution_name).version


_unique = functools.partial(
    unique_everseen,
    key=py39.normalized_name,
)
"""
Wrapper for ``distributions`` to return unique distributions by name.
"""


def entry_points(roster: PluginRoster | None = None, **params: Any) -> EntryPoints:
    """Return EntryPoint objects for all installed packages.

    Pass selection parameters (group or name) to filter the
    result to entry points matching those properties (see
    EntryPoints.select()).

    Pass a :class:`PluginRoster` as ``roster`` to read only the roster's
    currently ``ready`` declarations instead of scanning the environment;
    the remaining keyword parameters filter those entry points using the
    same matching rules. Entry points returned for a roster carry an
    admission guard and raise :class:`RuntimeError` from
    :meth:`EntryPoint.load` once a roster reload retires or changes them.

    :return: EntryPoints for all installed packages (or the roster).
    """
    if roster is not None:
        return roster._entry_points(**params)
    eps = itertools.chain.from_iterable(
        dist.entry_points for dist in _unique(distributions())
    )
    return EntryPoints(eps).select(**params)


def files(
    distribution_name: str, audit: AuditReport | None = None
) -> list[PackagePath] | None:
    """Return a list of files for the named package.

    :param distribution_name: The name of the distribution package to query.
    :param audit: An :class:`AuditReport` from :func:`audit_install`. When
        provided, only the paths whose audit status for this distribution is
        ``verified`` are returned, without reading the file system.
    :return: List of files composing the distribution.
    """
    if audit is None:
        return distribution(distribution_name).files
    return _audited_files(audit, distribution_name)


def _audited_files(audit: AuditReport, distribution_name: str) -> list[PackagePath]:
    name = audit.resolve_name(distribution_name)
    if name is None:
        raise PackageNotFoundError(distribution_name)
    # A PathDistribution anchored at the audited metadata directory lets the
    # returned PackagePath objects locate their files if the caller asks;
    # constructing it performs no file system access.
    dist = PathDistribution(audit.info_dir(name))
    result = []
    for record_path, digest in audit.verified_entries(name):
        package_path = PackagePath(record_path)
        package_path.hash = FileHash(digest)
        package_path.size = None
        package_path.dist = dist
        result.append(package_path)
    return result


def requires(distribution_name: str) -> list[str] | None:
    """
    Return a list of requirements for the named package.

    :return: An iterable of requirements, suitable for
        packaging.requirement.Requirement.
    """
    return distribution(distribution_name).requires


def packages_distributions(
    audit: AuditReport | None = None,
) -> Mapping[str, list[str]]:
    """
    Return a mapping of top-level packages to their
    distributions.

    >>> import collections.abc
    >>> pkgs = packages_distributions()
    >>> all(isinstance(dist, collections.abc.Sequence) for dist in pkgs.values())
    True

    Pass an :class:`AuditReport` from :func:`audit_install` to infer the
    mapping solely from the ``verified`` ``PackagePath`` entries of the
    audited manifests. No file system access is performed in that mode.
    """
    if audit is not None:
        return _packages_distributions_from_audit(audit)
    pkg_to_dist = collections.defaultdict(list)
    for dist in distributions():
        for pkg in _top_level_declared(dist) or _top_level_inferred(dist):
            pkg_to_dist[pkg].append(md_none(dist.metadata)['Name'])
    return dict(pkg_to_dist)


def _packages_distributions_from_audit(
    audit: AuditReport,
) -> dict[str, list[str]]:
    pkg_to_dist = collections.defaultdict(set)
    for name in audit.names():
        for package_path in _audited_files(audit, name):
            top_level = _get_toplevel_name(package_path)
            if '.' not in top_level:
                pkg_to_dist[top_level].add(name)
    return {
        top_level: sorted(dist_names)
        for top_level, dist_names in sorted(pkg_to_dist.items())
    }


def _top_level_declared(dist):
    return (dist.read_text('top_level.txt') or '').split()


def _topmost(name: PackagePath) -> str | None:
    """
    Return the top-most parent as long as there is a parent.
    """
    top, *rest = name.parts
    return top if rest else None


def _get_toplevel_name(name: PackagePath) -> str:
    """
    Infer a possibly importable module name from a name presumed on
    sys.path.

    >>> _get_toplevel_name(PackagePath('foo.py'))
    'foo'
    >>> _get_toplevel_name(PackagePath('foo'))
    'foo'
    >>> _get_toplevel_name(PackagePath('foo.pyc'))
    'foo'
    >>> _get_toplevel_name(PackagePath('foo/__init__.py'))
    'foo'
    >>> _get_toplevel_name(PackagePath('foo.pth'))
    'foo.pth'
    >>> _get_toplevel_name(PackagePath('foo.dist-info'))
    'foo.dist-info'
    """
    # Defer import of inspect for performance (python/cpython#118761)
    import inspect

    return _topmost(name) or inspect.getmodulename(name) or str(name)


def _top_level_inferred(dist):
    opt_names = set(map(_get_toplevel_name, always_iterable(dist.files)))

    def importable_name(name):
        return '.' not in name

    return filter(importable_name, opt_names)


# ---------------------------------------------------------------------------
# Read-only auditing of mixed install directories
# ---------------------------------------------------------------------------

AUDIT_STATUS_UNSAFE = 'unsafe'
"""Path traverses a symlink, or exists but is not a regular file."""

AUDIT_STATUS_MISSING = 'missing'
"""The claimed path cannot be found."""

AUDIT_STATUS_UNVERIFIED = 'unverified'
"""The RECORD row carries no digest, so the content cannot be checked."""

AUDIT_STATUS_MISMATCH = 'mismatch'
"""The RECORD digest does not match the file content."""

AUDIT_STATUS_VERIFIED = 'verified'
"""Exactly one manifest's digest matches the current content."""

AUDIT_STATUS_CONFLICT = 'conflict'
"""Two or more manifests' digests match the same path."""

_DIST_INFO_SUFFIX = '.dist-info'
_SHA256_DIGEST_PREFIX = 'sha256='
_DIGEST_PATTERN = re.compile(r'sha256=([A-Za-z0-9_-]+)\Z')


def _validate_record_path(record_path: Any) -> str:
    """Validate a RECORD path as a relative POSIX path without tricky segments."""
    if not isinstance(record_path, str) or not record_path:
        raise ValueError(
            f'Invalid RECORD path {record_path!r}: expected a non-empty '
            'relative POSIX path'
        )
    if '\x00' in record_path:
        raise ValueError(f'Invalid RECORD path {record_path!r}: NUL byte')
    for segment in record_path.split('/'):
        if segment == '' or segment == '.' or segment == '..':
            raise ValueError(
                f'Invalid RECORD path {record_path!r}: paths must be relative '
                'POSIX paths with no empty segments, "." or ".."'
            )
    return record_path


def _validate_record_digest(digest: Any) -> str:
    """Validate the RECORD digest column.

    The column is either empty or ``sha256=`` followed by unpadded
    URL-safe Base64. Return the Base64 payload when valid.
    """
    if digest == '':
        return ''
    if not isinstance(digest, str):
        raise ValueError(f'Invalid RECORD digest {digest!r}: expected a string')
    match = _DIGEST_PATTERN.fullmatch(digest)
    if match is None:
        raise ValueError(
            f'Invalid RECORD digest {digest!r}: expected an empty column or '
            '"sha256=" followed by unpadded URL-safe Base64'
        )
    payload = match.group(1)
    if len(payload) % 4 == 1:
        raise ValueError(f'Invalid RECORD digest {digest!r}: malformed Base64')
    try:
        base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(
            f'Invalid RECORD digest {digest!r}: not valid unpadded '
            f'URL-safe Base64 ({exc})'
        ) from exc
    return payload


def _sha256_digest_payload(data: bytes) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        .rstrip(b'=')
        .decode('ascii')
    )


def _classify_audit_claim(root: pathlib.Path, record_path: str, digest: str) -> str:
    """Determine the individual status of one ``(path, distribution)`` claim.

    The filesystem is inspected with ``lstat`` component by component so
    that a symlink anywhere along the path is reported as ``unsafe`` rather
    than followed.
    """
    location = root
    segments = record_path.split('/')
    info = None
    for index, segment in enumerate(segments):
        location = location / segment
        try:
            info = os.lstat(location)
        except FileNotFoundError:
            return AUDIT_STATUS_MISSING
        except OSError:
            return AUDIT_STATUS_UNSAFE
        mode = info.st_mode
        if stat.S_ISLNK(mode):
            return AUDIT_STATUS_UNSAFE
        if index < len(segments) - 1 and not stat.S_ISDIR(mode):
            # An intermediate component is a regular file or another
            # non-directory, so the remainder cannot be traversed.
            return AUDIT_STATUS_UNSAFE
    if info is None or not stat.S_ISREG(info.st_mode):
        return AUDIT_STATUS_UNSAFE
    if not digest:
        return AUDIT_STATUS_UNVERIFIED
    try:
        data = location.read_bytes()
    except OSError:
        return AUDIT_STATUS_UNSAFE
    expected = _sha256_digest_payload(data)
    recorded = digest[len(_SHA256_DIGEST_PREFIX) :]
    if hmac.compare_digest(expected, recorded):
        return AUDIT_STATUS_VERIFIED
    return AUDIT_STATUS_MISMATCH


def _aggregate_audit_statuses(statuses: Mapping[str, str]) -> dict[str, str]:
    """Apply the verified/conflict rule for one path across manifests."""
    matching = [
        name for name, status in statuses.items() if status == AUDIT_STATUS_VERIFIED
    ]
    if len(matching) > 1:
        return {
            name: (AUDIT_STATUS_CONFLICT if status == AUDIT_STATUS_VERIFIED else status)
            for name, status in statuses.items()
        }
    return dict(statuses)


class _AuditManifest:
    """A single audited ``.dist-info`` directory and its RECORD snapshot."""

    __slots__ = ('name', 'info_dir', 'directory', 'entries', 'digests')

    def __init__(
        self,
        name: str,
        info_dir: pathlib.Path,
        directory: str,
        entries: list[tuple[str, str]],
    ) -> None:
        self.name = name
        self.info_dir = info_dir
        self.directory = directory
        # Ordered (path, full digest column) pairs from the first RECORD read.
        self.entries = entries
        self.digests = dict(entries)


class AuditReport:
    """The result of :func:`audit_install`.

    The report keeps the RECORD manifests captured during the initial audit
    (the "first manifest") and the current verification status of every
    claim. :meth:`claims` returns an independent snapshot; :meth:`recheck`
    re-verifies named paths against the current file contents and commits
    the whole batch atomically.
    """

    def __init__(
        self,
        root: str | os.PathLike[str],
        manifests: list[_AuditManifest],
        claims: dict[str, dict[str, str]],
    ) -> None:
        self._root = pathlib.Path(root)
        self._manifests = manifests
        self._by_name = {manifest.name: manifest for manifest in manifests}
        self._claims = claims
        self._lock = threading.RLock()

    @property
    def root(self) -> pathlib.Path:
        """The audited install directory."""
        return self._root

    def names(self) -> tuple[str, ...]:
        """Return the distinct distribution names (METADATA ``Name``)."""
        return tuple(manifest.name for manifest in self._manifests)

    def resolve_name(self, name: str) -> str | None:
        """Resolve a caller-supplied name to an audited METADATA name.

        Exact matches win; otherwise PEP 503-style normalization is tried
        (the same normalization used by distribution discovery).
        """
        if name in self._by_name:
            return name
        prepared = Prepared(name)
        if not prepared.normalized:
            return None
        matches = [
            manifest.name
            for manifest in self._manifests
            if Prepared.normalize(manifest.name) == prepared.normalized
        ]
        return matches[0] if len(matches) == 1 else None

    def info_dir(self, name: str) -> pathlib.Path:
        """Return the ``.dist-info`` directory for the given report name."""
        return self._by_name[name].info_dir

    def claims(self) -> dict[str, dict[str, str]]:
        """Return a fresh ``{path: {distribution_name: status}}`` mapping.

        The returned mapping and its nested dictionaries are copies; later
        :meth:`recheck` calls never mutate values already returned.
        """
        with self._lock:
            return {
                record_path: dict(statuses)
                for record_path, statuses in self._claims.items()
            }

    def verified_entries(self, name: str) -> list[tuple[str, str]]:
        """Return ordered ``(path, digest)`` pairs currently ``verified``.

        Only entries belonging to ``name`` whose status is exactly
        ``verified`` are returned; ``conflict`` entries are excluded.
        """
        with self._lock:
            manifest = self._by_name[name]
            return [
                (record_path, digest)
                for record_path, digest in manifest.entries
                if self._claims.get(record_path, {}).get(name) == AUDIT_STATUS_VERIFIED
            ]

    def recheck(self, *paths: str) -> None:
        """Re-verify the named paths using the captured first manifests.

        Only the current contents of the named files are read; RECORD and
        METADATA are not re-read. Every named path must be known to the
        report and at least one path must be supplied. On any validation
        error ``ValueError`` is raised and the report is left unchanged.
        All status updates for the batch are committed together under a
        lock, so concurrent rechecks are serialized in a linearizable order.
        """
        if not paths:
            raise ValueError('recheck requires at least one path')
        unknown = [
            path
            for path in paths
            if not isinstance(path, str) or path not in self._claims
        ]
        if unknown:
            raise ValueError(f'recheck received unknown path(s): {unknown!r}')
        with self._lock:
            updates: dict[str, dict[str, str]] = {}
            for record_path in paths:
                statuses: dict[str, str] = {}
                for manifest in self._manifests:
                    if record_path not in manifest.digests:
                        continue
                    statuses[manifest.name] = _classify_audit_claim(
                        self._root,
                        record_path,
                        manifest.digests[record_path],
                    )
                updates[record_path] = _aggregate_audit_statuses(statuses)
            self._claims.update(updates)


def _read_audit_dist_name(metadata_file: pathlib.Path, directory: str) -> str:
    try:
        text = metadata_file.read_text(encoding='utf-8')
    except OSError as exc:
        raise ValueError(f'Cannot read METADATA in {directory!r}: {exc}') from exc
    name = email.message_from_string(text)['Name']
    if name is None:
        raise ValueError(f'METADATA in {directory!r} is missing a Name header')
    name = name.strip()
    if not name:
        raise ValueError(f'METADATA in {directory!r} has an empty Name')
    return name


def _read_audit_record(
    record_file: pathlib.Path, directory: str
) -> list[tuple[str, str]]:
    import csv

    try:
        text = record_file.read_text(encoding='utf-8')
    except OSError as exc:
        raise ValueError(f'Cannot read RECORD in {directory!r}: {exc}') from exc
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for row in csv.reader(text.splitlines()):
        if not row:
            continue
        record_path = row[0]
        digest = row[1] if len(row) > 1 else ''
        _validate_record_path(record_path)
        _validate_record_digest(digest)
        if record_path in seen:
            raise ValueError(
                f'Duplicate path {record_path!r} in RECORD of {directory!r}: '
                'paths within a manifest must not repeat'
            )
        seen.add(record_path)
        entries.append((record_path, digest))
    return entries


def _initial_audit_claims(
    root: pathlib.Path, manifests: list[_AuditManifest]
) -> dict[str, dict[str, str]]:
    individual: dict[str, dict[str, str]] = {}
    for manifest in manifests:
        for record_path, digest in manifest.entries:
            status = _classify_audit_claim(root, record_path, digest)
            individual.setdefault(record_path, {})[manifest.name] = status
    return {
        record_path: _aggregate_audit_statuses(statuses)
        for record_path, statuses in individual.items()
    }


def audit_install(root: str | os.PathLike[str]) -> AuditReport:
    """Read-only audit of an installed-directory root.

    Only ``.dist-info`` directories directly under ``root`` that contain a
    ``RECORD`` file are considered. The distribution name is taken from
    each ``METADATA`` ``Name`` header and names must be distinct. Each
    RECORD is validated: paths must be relative POSIX paths without empty
    segments, ``.`` or ``..``; paths must be unique within the manifest;
    and the digest column must be empty or ``sha256=`` plus unpadded
    URL-safe Base64. Any violating manifest raises :class:`ValueError`.

    The returned :class:`AuditReport` holds the first-read manifests and
    the initial claims. Use :meth:`AuditReport.claims` for the status
    mapping and :meth:`AuditReport.recheck` to re-verify named paths after
    files change.
    """
    root_path = pathlib.Path(root)
    manifests: list[_AuditManifest] = []
    names: dict[str, str] = {}
    for child in sorted(os.listdir(root_path)):
        if not child.endswith(_DIST_INFO_SUFFIX):
            continue
        info_dir = root_path / child
        record_file = info_dir / 'RECORD'
        if not os.path.isdir(info_dir) or not os.path.isfile(record_file):
            continue
        name = _read_audit_dist_name(info_dir / 'METADATA', child)
        if name in names:
            raise ValueError(
                f'Duplicate distribution name {name!r} from {names[name]!r} '
                f'and {child!r}; METADATA Name values must be distinct'
            )
        names[name] = child
        entries = _read_audit_record(record_file, child)
        manifests.append(_AuditManifest(name, info_dir, child, entries))
    claims = _initial_audit_claims(root_path, manifests)
    return AuditReport(root_path, manifests, claims)
