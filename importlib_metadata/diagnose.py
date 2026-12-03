"""
Diagnostics for installed distributions.

Besides the historical ``sys.path`` inspection and the ``--audit``
command, this module provides offline impact analysis for patch
triage: :func:`capture_impact` scans a set of directories once, while
they are stable, and the returned :class:`ImpactView` reports which
distributions still resolve to a given version of a target when some
of the directories go offline.
"""

from __future__ import annotations

import argparse
import functools
import itertools
import json
import sys
import typing

from . import Distribution, _canonicalize_name, _directory_list, audit_install
from ._requirements import evaluate_marker, marker_environment, parse_requirement


def inspect(path):
    print("Inspecting", path)
    dists = list(Distribution.discover(path=[path]))
    if not dists:
        return
    print("Found", len(dists), "packages:", end=' ')
    print(', '.join(dist.name for dist in dists))


def audit(root):
    report = audit_install(root)
    json.dump(report.claims(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write('\n')


class CapturedDistribution(typing.NamedTuple):
    """One installed copy captured by :func:`capture_impact`."""

    path: str
    """Directory (from the captured ``paths``) holding this copy."""
    name: str
    """Normalized distribution name."""
    version: str | None
    """Version string as captured from the metadata."""
    dependencies: frozenset
    """Normalized names of the applicable dependencies."""


def capture_impact(paths) -> ImpactView:
    """
    Capture the name, version and dependencies of every distribution
    copy installed directly under the ordered directories in ``paths``.

    The scan happens once, while the directories are stable; the
    returned :class:`ImpactView` answers queries without reading the
    file system again. Dependencies keep only the distribution name
    (version constraints and requested extras are ignored) and
    environment markers are evaluated against the environment at
    capture time with ``extra`` bound to the empty string. Invalid
    directory lists and unparseable requirement declarations raise
    ``ValueError``.
    """
    directories = _directory_list(paths)
    environment = marker_environment()
    copies = []
    for index, directory in enumerate(directories):
        seen = set()
        for dist in Distribution.discover(path=[directory]):
            metadata = dist.metadata
            raw_name = metadata['Name'] if metadata is not None else None
            if not raw_name:
                raise ValueError(
                    f'distribution in {directory!r} does not provide a Name'
                )
            name = _canonicalize_name(raw_name)
            if name in seen:
                raise ValueError(
                    f'multiple distributions named {name!r} in {directory!r}'
                )
            seen.add(name)
            version = metadata['Version'] if metadata is not None else None
            dependencies = _dependencies_of(dist, name, environment)
            copies.append((index, name, version, dependencies))
    return ImpactView(directories, copies)


def _dependencies_of(dist, name, environment):
    dependencies = set()
    for text in dist.requires or []:
        try:
            requirement, marker = parse_requirement(text)
            applies = marker is None or evaluate_marker(marker, environment)
        except ValueError as exc:
            raise ValueError(f'unparseable requirement {text!r} of {name!r}') from exc
        if applies:
            dependencies.add(_canonicalize_name(requirement))
    return frozenset(dependencies)


class ImpactView:
    """
    A stable snapshot of every distribution copy captured by
    :func:`capture_impact`.

    Impact queries are answered from the captured metadata only; the
    file system is never consulted again.
    """

    def __init__(self, directories, copies):
        self._directories = tuple(directories)
        self._copies = tuple(copies)

    @property
    def paths(self) -> tuple:
        """The captured directory list, in order."""
        return self._directories

    @property
    def copies(self) -> tuple:
        """Every captured copy as a :class:`CapturedDistribution`."""
        return tuple(
            CapturedDistribution(self._directories[index], name, version, deps)
            for index, name, version, deps in self._copies
        )

    def impact(self, name, version, *, optional=()) -> dict:
        """
        Classify every captured distribution by whether it still
        reaches ``name == version`` when the optional directories go
        offline.

        ``optional`` holds the zero-based indices (into the captured
        ``paths``) of the directories that may go offline; every subset
        of them defines one layout in which each directory's copies
        stay or go offline together. In each layout the effective copy
        of every distribution is selected per
        ``Distribution.discover(..., effective=True)`` and only the
        dependencies of the selected copies are followed. A
        distribution is affected in a layout when it reaches the target
        through at least one dependency edge and the selected target
        copy's version string equals ``version``; cycles alone do not
        produce impact.

        Returns a mapping of every captured distribution (except the
        target), keyed by normalized name, to ``'always'`` (affected in
        every layout), ``'sometimes'`` (affected in some layouts) or
        ``'never'``. The layouts are evaluated symbolically, not by
        enumerating them one by one.
        """
        if not isinstance(name, str) or not name:
            raise ValueError('name must be a non-empty string')
        if not isinstance(version, str):
            raise ValueError('version must be a string')
        target = _canonicalize_name(name)
        optional_set = _optional_set(optional, len(self._directories))
        homes: dict[str, list] = {}
        versions = {}
        dependencies = {}
        for index, captured_name, captured_version, deps in self._copies:
            homes.setdefault(captured_name, []).append(index)
            versions[captured_name, index] = captured_version
            dependencies[captured_name, index] = deps
        gate = _target_gate(target, version, homes, versions, optional_set)
        conditions = _reachability(target, gate, homes, dependencies, optional_set)
        return {
            captured_name: _classify(conditions[captured_name])
            for captured_name in sorted(homes)
            if captured_name != target
        }


def _optional_set(optional, count):
    try:
        indices = tuple(optional)
    except TypeError:
        raise ValueError(
            'optional must be an iterable of directory indices'
        ) from None
    for index in indices:
        if not isinstance(index, int):
            raise ValueError(f'optional index is not an integer: {index!r}')
        if not 0 <= index < count:
            raise ValueError(f'optional index out of range: {index!r}')
    return frozenset(indices)


def _selection_term(homes, index, optional):
    """
    Layout condition under which the copy at directory ``index`` is the
    one effective discovery selects: every earlier directory holding
    the same distribution is offline and the directory itself is
    online. ``None`` when an always-online directory shadows the copy
    in every layout.
    """
    literals = {}
    for other in homes:
        if other == index:
            break
        if other not in optional:
            return None
        literals[other] = False
    if index in optional:
        literals[index] = True
    return frozenset(literals.items())


def _target_gate(target, version, homes, versions, optional):
    return _simplify([
        term
        for index in homes.get(target, ())
        if versions[target, index] == version
        if (term := _selection_term(homes[target], index, optional)) is not None
    ])


def _reachability(target, gate, homes, dependencies, optional):
    """
    For every captured distribution, the exact layout condition under
    which it reaches the (version-matching) target through at least one
    dependency edge, as a DNF over directory online/offline literals.

    The conditions are propagated to a fixed point over the dependency
    graph, so the 2**n directory layouts are never enumerated.
    """
    conditions = {name: frozenset() for name in homes}
    conditions[target] = gate
    for _ in range(len(homes)):
        changed = False
        for name, indices in homes.items():
            if name == target:
                continue
            accumulated = conditions[name]
            for index in indices:
                selection = _selection_term(indices, index, optional)
                if selection is None:
                    continue
                for dep in dependencies[name, index]:
                    dep_condition = conditions.get(dep)
                    if not dep_condition:
                        continue
                    accumulated = _dnf_or(
                        accumulated, _dnf_and([selection], dep_condition)
                    )
            if accumulated != conditions[name]:
                conditions[name] = accumulated
                changed = True
        if not changed:
            break
    return conditions


def _classify(condition):
    if not condition:
        return 'never'
    if _covers_all_layouts(condition):
        return 'always'
    return 'sometimes'


def _merge_terms(first, second):
    merged = dict(first)
    for var, value in second:
        if merged.setdefault(var, value) != value:
            return None
    return frozenset(merged.items())


def _simplify(terms):
    terms = set(terms)
    if frozenset() in terms:
        return frozenset([frozenset()])
    return frozenset(
        term for term in terms if not any(other < term for other in terms)
    )


def _dnf_and(left, right):
    return _simplify(
        merged
        for first in left
        for second in right
        if (merged := _merge_terms(first, second)) is not None
    )


def _dnf_or(left, right):
    return _simplify(itertools.chain(left, right))


def _restrict(terms, var, value):
    return frozenset(
        frozenset((k, v) for k, v in term if k != var)
        for term in terms
        if dict(term).get(var, value) == value
    )


@functools.lru_cache(maxsize=None)
def _covers_all_layouts(terms):
    """
    Whether the DNF ``terms`` holds in every layout (is a tautology
    over the optional-directory variables).
    """
    if frozenset() in terms:
        return True
    if not terms:
        return False
    var = next(iter(next(iter(terms))))[0]
    return _covers_all_layouts(_restrict(terms, var, True)) and _covers_all_layouts(
        _restrict(terms, var, False)
    )


def _default_argv():
    # When executed as ``python -m importlib_metadata.diagnose`` the process
    # arguments carry the CLI options. When the module is imported and
    # ``run()`` is called in-process (for example from tests), preserve the
    # historical behavior of inspecting ``sys.path`` instead of parsing the
    # host test runner's arguments.
    if __name__ == '__main__':
        return sys.argv[1:]
    return []


def run(argv=None):
    parser = argparse.ArgumentParser(
        prog='python -m importlib_metadata.diagnose',
        description=(
            'Inspect distributions on sys.path, audit an install directory, '
            'or analyze the impact of directories going offline.'
        ),
    )
    parser.add_argument(
        '--audit',
        metavar='ROOT',
        default=None,
        help=(
            'audit the .dist-info manifests directly under ROOT and print '
            'the initial claims as JSON'
        ),
    )
    parser.add_argument(
        '--impact',
        nargs=2,
        metavar=('NAME', 'VERSION'),
        default=None,
        help=(
            'capture the distributions under the ROOT directories and '
            'print, as JSON, which of them still reach NAME == VERSION '
            'when the optional directories go offline'
        ),
    )
    parser.add_argument(
        '--optional',
        metavar='INDEX',
        type=int,
        action='append',
        default=[],
        help=(
            'zero-based index of a ROOT directory that may go offline; '
            'may be repeated (only meaningful with --impact)'
        ),
    )
    parser.add_argument(
        'roots',
        nargs='*',
        metavar='ROOT',
        help='directories to capture for --impact, in path order',
    )
    args = parser.parse_args(_default_argv() if argv is None else argv)
    if args.impact is not None:
        if args.audit is not None:
            parser.error('--audit and --impact are mutually exclusive')
        if not args.roots:
            parser.error('--impact requires at least one ROOT directory')
        name, version = args.impact
        try:
            view = capture_impact(args.roots)
            result = view.impact(name, version, optional=args.optional)
        except ValueError as exc:
            parser.error(str(exc))
        json.dump(result, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write('\n')
        return
    if args.roots:
        parser.error('ROOT directories require --impact')
    if args.audit is not None:
        audit(args.audit)
        return
    for path in sys.path:
        inspect(path)


if __name__ == '__main__':
    run()
