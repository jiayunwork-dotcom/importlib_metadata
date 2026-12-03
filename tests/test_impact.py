"""
Tests for effective discovery and offline impact analysis.

These tests build installation trees with the shared fixtures in
``tests/fixtures.py`` (``SiteDir``/``build_files`` and the concrete
distribution fixtures) and exercise ``Distribution.discover(...,
effective=True)``, ``importlib_metadata.diagnose.capture_impact``,
``ImpactView.impact`` and the
``python -m importlib_metadata.diagnose --impact NAME VERSION ROOT ...``
command.
"""

from __future__ import annotations

import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

from importlib_metadata import Distribution, diagnose

from . import fixtures


def dist_info(name, version, *requires):
    """Build a FilesSpec fragment for one ``.dist-info`` directory."""
    metadata = f'Name: {name}\nVersion: {version}\n' + ''.join(
        f'Requires-Dist: {requirement}\n' for requirement in requires
    )
    return {f'{name}-{version}.dist-info': {'METADATA': metadata}}


def merged(*specs):
    result: fixtures.FilesSpec = {}
    for spec in specs:
        result.update(spec)
    return result


def subprocess_env():
    env = os.environ.copy()
    repo_root = str(pathlib.Path(__file__).resolve().parent.parent)
    env['PYTHONPATH'] = repo_root + os.pathsep + env.get('PYTHONPATH', '')
    return env


class ImpactTestCase(fixtures.Fixtures, unittest.TestCase):
    def make_dir(self, spec):
        path = self.fixtures.enter_context(fixtures.tmp_path())
        fixtures.build_files(spec, path)
        return str(path)

    def make_view(self, *specs):
        dirs = [self.make_dir(spec) for spec in specs]
        return dirs, diagnose.capture_impact(dirs)


class EffectiveDiscoveryTests(ImpactTestCase):
    def test_earliest_directory_wins(self):
        first = self.make_dir(dist_info('app', '2.0'))
        second = self.make_dir(dist_info('app', '1.0'))
        (dist,) = Distribution.discover(path=[first, second], effective=True)
        assert dist.version == '2.0'
        (dist,) = Distribution.discover(path=[second, first], effective=True)
        assert dist.version == '1.0'

    def test_default_discovery_keeps_every_copy(self):
        first = self.make_dir(dist_info('app', '2.0'))
        second = self.make_dir(dist_info('app', '1.0'))
        versions = sorted(
            dist.version for dist in Distribution.discover(path=[first, second])
        )
        assert versions == ['1.0', '2.0']

    def test_disjoint_names_are_all_returned(self):
        first = self.make_dir(dist_info('app', '1.0'))
        second = self.make_dir(merged(dist_info('app', '2.0'), dist_info('lib', '3.0')))
        found = Distribution.discover(path=[first, second], effective=True)
        assert sorted((dist.name, dist.version) for dist in found) == [
            ('app', '1.0'),
            ('lib', '3.0'),
        ]

    def test_names_are_normalized(self):
        first = self.make_dir({
            'Foo_Bar-1.0.dist-info': {
                'METADATA': 'Name: foo.bar\nVersion: 1.0\n'
            },
        })
        second = self.make_dir(dist_info('foo-bar', '2.0'))
        (dist,) = Distribution.discover(path=[first, second], effective=True)
        assert dist.version == '1.0'

    def test_name_filter_is_honored(self):
        first = self.make_dir(merged(dist_info('app', '2.0'), dist_info('lib', '1.0')))
        second = self.make_dir(dist_info('app', '1.0'))
        (dist,) = Distribution.discover(
            path=[first, second], name='app', effective=True
        )
        assert dist.version == '2.0'

    def test_same_directory_duplicates_rejected(self):
        root = self.make_dir(merged(
            {'app-1.0.dist-info': {'METADATA': 'Name: app\nVersion: 1.0\n'}},
            {'app-2.0.dist-info': {'METADATA': 'Name: App\nVersion: 2.0\n'}},
        ))
        other = self.make_dir(dist_info('lib', '1.0'))
        with self.assertRaises(ValueError):
            list(Distribution.discover(path=[root, other], effective=True))

    def test_invalid_paths_rejected(self):
        root = self.make_dir(dist_info('app', '1.0'))
        missing = str(pathlib.Path(root, 'missing'))
        cases = [
            [],
            [root, root],
            [root, root + os.sep],
            [root, missing],
            root,
            None,
        ]
        for paths in cases:
            with self.subTest(paths=paths):
                with self.assertRaises(ValueError):
                    list(Distribution.discover(path=paths, effective=True))


class CaptureImpactTests(ImpactTestCase):
    def test_captures_every_copy(self):
        first = self.make_dir(merged(
            dist_info('app', '2.0', 'target >= 1.0'),
            dist_info('target', '2.0'),
        ))
        second = self.make_dir(dist_info('target', '1.0'))
        view = diagnose.capture_impact([first, second])
        assert view.paths == (first, second)
        copies = {(copy.path, copy.name, copy.version) for copy in view.copies}
        assert copies == {
            (first, 'app', '2.0'),
            (first, 'target', '2.0'),
            (second, 'target', '1.0'),
        }
        (app,) = (copy for copy in view.copies if copy.name == 'app')
        assert app.dependencies == frozenset({'target'})

    def test_queries_do_not_read_disk(self):
        dirs, view = self.make_view(
            dist_info('app', '1.0', 'target'),
            dist_info('target', '1.0'),
        )
        for directory in dirs:
            shutil.rmtree(directory)
        assert view.impact('target', '1.0') == {'app': 'always'}

    def test_dependencies_drop_constraints_extras_and_markers(self):
        root = self.make_dir(dist_info(
            'app',
            '1.0',
            'direct[x] >= 1.0, < 2',
            "extra-only; extra == 'test'",
            'versioned; python_version >= "2.7"',
            'ruled-out; python_version < "2.0"',
        ))
        view = diagnose.capture_impact([root])
        (copy,) = view.copies
        assert copy.dependencies == frozenset({'direct', 'versioned'})

    def test_unparseable_requirements_rejected(self):
        cases = [
            '???',
            'foo;',
            'foo; python_version >> "3"',
            'foo [bar',
            'foo; unknown_variable == "1"',
        ]
        for requirement in cases:
            with self.subTest(requirement=requirement):
                root = self.make_dir(dist_info('app', '1.0', requirement))
                with self.assertRaises(ValueError):
                    diagnose.capture_impact([root])

    def test_invalid_paths_rejected(self):
        root = self.make_dir(dist_info('app', '1.0'))
        cases = [[], [root, root], [root + os.sep, root], [root + '/missing'], root]
        for paths in cases:
            with self.subTest(paths=paths):
                with self.assertRaises(ValueError):
                    diagnose.capture_impact(paths)

    def test_same_directory_duplicates_rejected(self):
        root = self.make_dir(merged(
            {'app-1.0.dist-info': {'METADATA': 'Name: app\nVersion: 1.0\n'}},
            {'app-2.0.dist-info': {'METADATA': 'Name: App\nVersion: 2.0\n'}},
        ))
        with self.assertRaises(ValueError):
            diagnose.capture_impact([root])


class ImpactAnalysisTests(ImpactTestCase):
    def test_direct_dependency(self):
        _, view = self.make_view(
            dist_info('app', '1.0', 'target >= 1.0'),
            dist_info('target', '1.0'),
        )
        assert view.impact('target', '1.0') == {'app': 'always'}
        assert view.impact('target', '2.0') == {'app': 'never'}

    def test_target_excluded_and_keys_normalized(self):
        _, view = self.make_view(
            {
                'Foo_Bar-1.0.dist-info': {
                    'METADATA': 'Name: foo.bar\nVersion: 1.0\nRequires-Dist: Target\n'
                },
            },
            dist_info('target', '1.0'),
        )
        assert view.impact('TARGET', '1.0') == {'foo-bar': 'always'}

    def test_shadowed_target_version_selected_per_layout(self):
        _, view = self.make_view(
            dist_info('target', '2.0'),
            dist_info('target', '1.0'),
            dist_info('app', '1.0', 'target'),
        )
        # Without optional directories the shadowing copy always wins.
        assert view.impact('target', '2.0') == {'app': 'always'}
        assert view.impact('target', '1.0') == {'app': 'never'}
        # With the first directory optional, each version is selected in
        # exactly one of the two layouts.
        assert view.impact('target', '1.0', optional=(0,)) == {'app': 'sometimes'}
        assert view.impact('target', '2.0', optional=(0,)) == {'app': 'sometimes'}
        # Making the shadowed directory optional changes nothing.
        assert view.impact('target', '2.0', optional=(1,)) == {'app': 'always'}
        assert view.impact('target', '1.0', optional=(1,)) == {'app': 'never'}

    def test_transitive_dependencies_and_missing_target(self):
        _, view = self.make_view(
            dist_info('app', '1.0', 'mid', 'ghost'),
            dist_info('mid', '1.0', 'target'),
            dist_info('target', '1.0'),
        )
        assert view.impact('target', '1.0') == {'app': 'always', 'mid': 'always'}
        # A dependency that is not installed anywhere cannot be impacted.
        assert view.impact('ghost', '1.0') == {
            'app': 'never',
            'mid': 'never',
            'target': 'never',
        }

    def test_cycles_do_not_create_impact(self):
        _, view = self.make_view(merged(
            dist_info('target', '1.0', 'side', 'target'),
            dist_info('side', '1.0', 'target'),
            dist_info('loop-a', '1.0', 'loop-b'),
            dist_info('loop-b', '1.0', 'loop-a'),
        ))
        result = view.impact('target', '1.0')
        # side depends on the target; the target's own edges (including
        # the self-loop and the cycle back from side) do not count.
        assert result == {'loop-a': 'never', 'loop-b': 'never', 'side': 'always'}

    def test_dependency_of_shadowed_copy(self):
        _, view = self.make_view(
            dist_info('mid', '1.0'),
            merged(
                dist_info('app', '1.0', 'mid'),
                dist_info('mid', '2.0', 'target'),
                dist_info('target', '1.0'),
            ),
        )
        # mid 1.0 (no dependencies) shadows mid 2.0 (depends on target).
        assert view.impact('target', '1.0') == {'app': 'never', 'mid': 'never'}
        result = view.impact('target', '1.0', optional=(0,))
        assert result == {'app': 'sometimes', 'mid': 'sometimes'}

    def test_same_level_copies_move_together(self):
        # Both chain links live in the same optional directory, so no
        # layout takes exactly one of them offline.
        _, view = self.make_view(
            dist_info('app', '1.0', 'mid'),
            merged(dist_info('mid', '1.0', 'target'), dist_info('helper', '1.0')),
            dist_info('target', '1.0'),
        )
        result = view.impact('target', '1.0', optional=(1,))
        assert result == {'app': 'sometimes', 'helper': 'never', 'mid': 'sometimes'}

    def test_optional_validation(self):
        _, view = self.make_view(
            dist_info('app', '1.0', 'target'),
            dist_info('target', '1.0'),
        )
        cases = [(2,), (-1,), ('0',), (0.5,), (None,), 0]
        for optional in cases:
            with self.subTest(optional=optional):
                with self.assertRaises(ValueError):
                    view.impact('target', '1.0', optional=optional)

    def test_name_and_version_validation(self):
        _, view = self.make_view(dist_info('target', '1.0'))
        cases = [('', '1.0'), (None, '1.0'), ('target', 1.0), ('target', None)]
        for name, version in cases:
            with self.subTest(name=name, version=version):
                with self.assertRaises(ValueError):
                    view.impact(name, version)

    def test_many_optional_directories_are_not_enumerated(self):
        count = 25
        specs = [dist_info(f'link-{i}', '1.0', f'link-{i + 1}') for i in range(count)]
        specs.append(merged(
            dist_info(f'link-{count}', '1.0', 'target'),
            dist_info('direct', '1.0', 'target'),
            dist_info('target', '1.0'),
        ))
        _, view = self.make_view(*specs)
        # 2**25 layouts must not be rebuilt one by one.
        result = view.impact('target', '1.0', optional=tuple(range(count)))
        expected = {f'link-{i}': 'sometimes' for i in range(count)}
        expected[f'link-{count}'] = 'always'
        expected['direct'] = 'always'
        assert result == expected


class FixtureIntegrationTests(fixtures.DistInfoPkg, unittest.TestCase):
    """Capture and query the concrete fixture from tests/fixtures.py."""

    def test_capture_existing_fixture(self):
        view = diagnose.capture_impact([self.site_dir])
        (copy,) = view.copies
        assert copy.name == 'distinfo-pkg'
        assert copy.version == '1.0.0'
        # 'pytest; extra == test' is dropped: extra evaluates to ''.
        assert copy.dependencies == frozenset({'wheel'})

    def test_impact_against_fixture(self):
        wheel_dir = self.fixtures.enter_context(fixtures.tmp_path())
        fixtures.build_files(dist_info('wheel', '1.0'), wheel_dir)
        view = diagnose.capture_impact([self.site_dir, wheel_dir])
        assert view.impact('wheel', '1.0') == {'distinfo-pkg': 'always'}
        assert view.impact('wheel', '2.0') == {'distinfo-pkg': 'never'}


class EggInfoFixtureTests(fixtures.EggInfoPkg, unittest.TestCase):
    """Egg-info requires.txt entries are captured like Requires-Dist."""

    def test_capture_egg_info_requires(self):
        view = diagnose.capture_impact([self.site_dir])
        (copy,) = view.copies
        assert copy.name == 'egginfo-pkg'
        # The [test] section becomes an extra marker and is dropped.
        assert copy.dependencies == frozenset({'wheel'})


class ImpactCommandTests(ImpactTestCase):
    def make_chain(self):
        return self.make_view(
            merged(dist_info('app', '1.0', 'target'), dist_info('target', '2.0')),
            dist_info('target', '1.0'),
        )

    def test_impact_command_in_process(self):
        dirs, view = self.make_chain()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            diagnose.run(['--impact', 'target', '1.0', *dirs, '--optional', '0'])
        assert json.loads(buffer.getvalue()) == view.impact(
            'target', '1.0', optional=(0,)
        )

    def test_impact_command_subprocess(self):
        dirs, view = self.make_chain()
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                '--impact',
                'target',
                '1.0',
                *dirs,
                '--optional',
                '0',
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == view.impact('target', '1.0', optional=(0,))

    def run_impact_subprocess(self, *args):
        return subprocess.run(
            [sys.executable, '-m', 'importlib_metadata.diagnose', *args],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )

    def test_impact_command_invalid_arguments_exit_2(self):
        dirs, _ = self.make_chain()
        cases = [
            # no ROOT directory
            ['--impact', 'target', '1.0'],
            # optional index out of range
            ['--impact', 'target', '1.0', *dirs, '--optional', '9'],
            # negative optional index
            ['--impact', 'target', '1.0', *dirs, '--optional', '-1'],
            # non-integer optional index
            ['--impact', 'target', '1.0', *dirs, '--optional', 'x'],
            # ROOT directories without --impact
            dirs,
            # --audit and --impact are mutually exclusive
            ['--audit', dirs[0], '--impact', 'target', '1.0', *dirs],
        ]
        for args in cases:
            with self.subTest(args=args):
                proc = self.run_impact_subprocess(*args)
                assert proc.returncode == 2, proc
                assert proc.stdout == ''

    def test_impact_command_invalid_metadata_exit_2(self):
        root = self.make_dir(dist_info('app', '1.0', '???'))
        proc = self.run_impact_subprocess('--impact', 'target', '1.0', root)
        assert proc.returncode == 2
        assert proc.stdout == ''

    def test_run_impact_invalid_in_process(self):
        dirs, _ = self.make_chain()
        cases = [
            ['--impact', 'target', '1.0'],
            ['--impact', 'target', '1.0', *dirs, '--optional', '9'],
        ]
        for args in cases:
            with self.subTest(args=args):
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        diagnose.run(args)
                assert ctx.exception.code == 2

    def test_legacy_behaviors_unchanged(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            diagnose.run([])
        assert 'Inspecting' in buffer.getvalue()
        proc = self.run_impact_subprocess()
        assert proc.returncode == 0, proc.stderr
        assert 'Inspecting' in proc.stdout
        assert not proc.stdout.lstrip().startswith('{')


if __name__ == '__main__':
    unittest.main()
