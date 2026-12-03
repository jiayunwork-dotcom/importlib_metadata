"""
Tests for the reloadable ``PluginRoster`` and the roster-backed
``entry_points(roster=...)`` API.

The happy-path command and API tests build the shared
``tests/fixtures.py`` ``DistInfoPkg`` tree (``distinfo_pkg-1.0.0.dist-info``
with the ``[entries]`` group and an importable ``mod.py``); the semantic and
concurrency tests build small installation trees with ``SiteDir`` and
``fixtures.build_files``.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from importlib_metadata import EntryPoint, PluginRoster, diagnose, entry_points

from . import fixtures


def subprocess_env() -> dict[str, str]:
    env = os.environ.copy()
    repo_root = str(pathlib.Path(__file__).resolve().parent.parent)
    env['PYTHONPATH'] = repo_root + os.pathsep + env.get('PYTHONPATH', '')
    return env


def write_text(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')


def _stress_loop(
    kind: str,
    *,
    roster: PluginRoster,
    ep: EntryPoint | None,
    barrier: threading.Barrier,
    stop: threading.Event,
    errors: list[BaseException],
) -> None:
    """One worker of the concurrent reload/query/load stress test."""
    try:
        barrier.wait(timeout=10)
        while not stop.is_set():
            if kind == 'reload':
                roster.reload()
            elif kind == 'status':
                roster.status()
            elif kind == 'query':
                entry_points(roster=roster)
            else:
                try:
                    ep.load()  # type: ignore[union-attr]
                except RuntimeError:
                    # A swap may revoke a ticket; that is the specified
                    # admission result, not a synchronization failure.
                    pass
    except BaseException as exc:  # pragma: no cover - failure reporting
        errors.append(exc)


class PluginRosterDistInfoPkgTests(fixtures.DistInfoPkg, unittest.TestCase):
    """The shared DistInfoPkg fixture: group ``entries`` with two names."""

    def test_initial_status_matches_fixture(self):
        roster = PluginRoster([self.site_dir], group='entries')
        assert roster.status() == {'main': 'ready', 'ns:sub': 'ready'}

    def test_paths_resolve_to_distinct_absolute_paths(self):
        roster = PluginRoster([self.site_dir], group='entries')
        assert roster.paths == (self.site_dir.resolve(),)
        assert all(path.is_absolute() for path in roster.paths)
        # The group is remembered for reloads and queries.
        assert roster.group == 'entries'

    def test_duplicate_resolved_paths_rejected(self):
        with self.assertRaises(ValueError):
            PluginRoster([self.site_dir, str(self.site_dir)], group='entries')

    def test_status_returns_independent_dict(self):
        roster = PluginRoster([self.site_dir], group='entries')
        status = roster.status()
        status['main'] = 'conflict'
        status['added'] = 'ready'
        assert roster.status() == {'main': 'ready', 'ns:sub': 'ready'}

    def test_entry_points_from_roster_are_ready_and_filterable(self):
        roster = PluginRoster([self.site_dir], group='entries')
        eps = entry_points(roster=roster)
        assert eps.names == {'main', 'ns:sub'}
        main = eps['main']
        assert isinstance(main.group, str)
        assert main.group == 'entries'
        assert main.name == 'main'
        assert main.value == 'mod:main'
        # The roster entry is attached to its located distribution.
        assert main.dist is not None
        assert main.dist.name == 'distinfo-pkg'
        assert main.dist.version == '1.0.0'

        assert entry_points(roster=roster, name='main').names == {'main'}
        assert entry_points(roster=roster, name='ns:sub').names == {'ns:sub'}
        assert entry_points(roster=roster, module='mod').select(attr='main').names == {
            'main',
            'ns:sub',
        }
        assert entry_points(roster=roster, group='entries').names == {
            'main',
            'ns:sub',
        }
        # Filters follow the original matching rules; another group matches nothing.
        assert entry_points(roster=roster, group='other') == ()
        assert entry_points(roster=roster, name='missing') == ()

    def test_roster_entry_point_loads_fixture_plugin(self):
        roster = PluginRoster([self.site_dir], group='entries')
        ep = entry_points(roster=roster, name='main')['main']
        loaded = ep.load()
        assert loaded.__name__ == 'main'
        # The fixture plugin is importable because OnSysPath put site_dir on
        # sys.path; the roster itself never imported it.
        assert 'mod' in sys.modules

    def test_construction_and_queries_do_not_import_plugin(self):
        roster = PluginRoster([self.site_dir], group='entries')
        assert 'mod' not in sys.modules
        with mock.patch('importlib_metadata.import_module') as import_module:
            status = roster.status()
            eps = entry_points(roster=roster)
            entry_points(roster=roster, name='main')
            roster.status()
        assert status == {'main': 'ready', 'ns:sub': 'ready'}
        assert eps.names == {'main', 'ns:sub'}
        import_module.assert_not_called()
        assert 'mod' not in sys.modules

    def test_entry_points_without_roster_keeps_environment_scan(self):
        # The roster parameter is optional; the historical call still works.
        ep = entry_points(group='entries')['main']
        assert ep.value == 'mod:main'
        assert ep.load().__name__ == 'main'

    def test_diagnose_plugin_roster_command_in_process(self):
        roster = PluginRoster([self.site_dir], group='entries')
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            diagnose.run(['--plugin-roster', 'entries', str(self.site_dir)])
        assert json.loads(buffer.getvalue()) == roster.status()

    def test_diagnose_plugin_roster_command_subprocess(self):
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                '--plugin-roster',
                'entries',
                str(self.site_dir),
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert (
            json.loads(proc.stdout)
            == PluginRoster([self.site_dir], group='entries').status()
        )

    def test_diagnose_plugin_roster_multiple_roots(self):
        extra = self.fixtures.enter_context(fixtures.tmp_path())
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                '--plugin-roster',
                'entries',
                str(self.site_dir),
                str(extra),
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == {'main': 'ready', 'ns:sub': 'ready'}

    def test_diagnose_plugin_roster_missing_root_exits_2(self):
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                '--plugin-roster',
                'entries',
                str(self.site_dir / 'does-not-exist'),
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 2
        assert 'error:' in proc.stderr

    def test_diagnose_plugin_roster_bad_declaration_exits_2(self):
        with fixtures.tmp_path() as root:
            fixtures.build_files(
                {
                    'bad-1.0.dist-info': {
                        'METADATA': 'Name: bad\nVersion: 1.0\n',
                        'entry_points.txt': (
                            '[plugins]\nbroken = this is not a reference!!\n'
                        ),
                    },
                },
                root,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    '-m',
                    'importlib_metadata.diagnose',
                    '--plugin-roster',
                    'plugins',
                    str(root),
                ],
                capture_output=True,
                text=True,
                env=subprocess_env(),
                timeout=120,
            )
            assert proc.returncode == 2
            assert 'error:' in proc.stderr

    def test_diagnose_plugin_roster_without_roots_exits_2(self):
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                '--plugin-roster',
                'entries',
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 2

    def test_diagnose_plugin_roster_error_in_process_raises_system_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            diagnose.run(['--plugin-roster', 'entries', str(self.site_dir / 'missing')])
        assert ctx.exception.code == 2

    def test_diagnose_help_documents_roster_syntax(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            with self.assertRaises(SystemExit) as ctx:
                diagnose.run(['--help'])
        assert ctx.exception.code == 0
        usage = buffer.getvalue()
        assert '--plugin-roster GROUP ROOT [ROOT ...]' in usage
        # The roster option and the legacy audit option are exclusive modes.
        assert '--audit ROOT' in usage

    def test_diagnose_without_roster_option_keeps_legacy_output(self):
        proc = subprocess.run(
            [sys.executable, '-m', 'importlib_metadata.diagnose'],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert 'Inspecting' in proc.stdout


class PluginRosterSemanticsTests(
    fixtures.OnSysPath, fixtures.SiteDir, unittest.TestCase
):
    """Build arbitrary roster trees under ``self.site_dir``."""

    def build_tree(self, spec: fixtures.FilesSpec) -> None:
        fixtures.build_files(spec, self.site_dir)

    def make_dist(
        self,
        dirname: str,
        *,
        group: str = 'plugins',
        lines: list[str],
        version: str = '1.0.0',
        dist_name: str | None = None,
        metadata: str | None = None,
    ) -> pathlib.Path:
        name = dist_name or dirname.partition('-')[0]
        meta = metadata or f'Name: {name}\nVersion: {version}\n'
        text = f'[{group}]\n' + '\n'.join(lines) + '\n'
        self.build_tree({
            dirname: {
                'METADATA': meta,
                'entry_points.txt': text,
            },
        })
        return self.site_dir / dirname

    def test_single_declaration_is_ready_and_filters_work(self):
        self.build_tree({
            'plug-1.0.dist-info': {
                'METADATA': 'Name: plug\nVersion: 1.0.0\n',
                'entry_points.txt': ('[plugins]\nworker = plug_mod:run [extra]\n'),
            },
            'plug_mod.py': 'def run():\n    return "ok"\n',
        })
        roster = PluginRoster([self.site_dir], group='plugins')
        assert roster.status() == {'worker': 'ready'}
        ep = entry_points(roster=roster)['worker']
        assert ep.value == 'plug_mod:run [extra]'
        assert ep.module == 'plug_mod'
        assert ep.attr == 'run'
        assert ep.extras == ['extra']
        assert ep.dist.version == '1.0.0'
        assert ep.load()() == 'ok'
        assert entry_points(roster=roster, module='plug_mod')['worker'] == ep
        assert entry_points(roster=roster, name='worker', attr='run').names == {
            'worker'
        }
        assert entry_points(roster=roster, extras=['extra']).names == {'worker'}
        assert entry_points(roster=roster, name='other') == ()

    def test_identical_declarations_count_as_conflict_across_dists(self):
        self.build_tree({
            'alpha-1.0.dist-info': {
                'METADATA': 'Name: alpha\nVersion: 1.0.0\n',
                'entry_points.txt': '[plugins]\nshared = same_mod:run\n',
            },
            'beta-2.0.dist-info': {
                'METADATA': 'Name: beta\nVersion: 2.0.0\n',
                'entry_points.txt': '[plugins]\nshared = same_mod:run\n',
            },
            'same_mod.py': 'def run():\n    return "same"\n',
        })
        roster = PluginRoster([self.site_dir], group='plugins')
        # Same distribution declaration value and even different dist names
        # still produce two declarations.
        assert roster.status() == {'shared': 'conflict'}
        assert list(entry_points(roster=roster)) == []
        assert entry_points(roster=roster).select(name='shared') == ()
        with self.assertRaises(KeyError):
            entry_points(roster=roster)['shared']

    def test_duplicate_name_lines_in_one_file_are_conflict(self):
        self.make_dist(
            'dup-1.0.dist-info',
            lines=['shared = same_mod:run', 'shared = same_mod:run'],
        )
        roster = PluginRoster([self.site_dir], group='plugins')
        assert roster.status() == {'shared': 'conflict'}

    def test_other_groups_egg_info_and_plain_dirs_are_ignored(self):
        self.build_tree({
            'ready-1.0.dist-info': {
                'METADATA': 'Name: ready\nVersion: 1.0\n',
                'entry_points.txt': (
                    '[plugins]\nworker = ready_mod:run\n'
                    '[other]\nworker = ready_mod:run\n'
                ),
            },
            'legacy.egg-info': {
                'PKG-INFO': 'Name: legacy\nVersion: 1.0\n',
                'entry_points.txt': '[plugins]\nlegacy = legacy_mod:run\n',
            },
            'plain-dir': {'note.txt': 'not metadata'},
            'no-ep-1.0.dist-info': {'METADATA': 'Name: no-ep\nVersion: 1.0\n'},
            'ready_mod.py': 'def run():\n    return "ready"\n',
            'legacy_mod.py': 'def run():\n    return "legacy"\n',
        })
        roster = PluginRoster([self.site_dir], group='plugins')
        # Only direct .dist-info entry_points in the requested group count;
        # the egg-info and the [other] section are out of scope.
        assert roster.status() == {'worker': 'ready'}

    def test_multiple_roots_are_scanned_in_order(self):
        root_a = self.site_dir / 'roots' / 'a'
        root_b = self.site_dir / 'roots' / 'b'
        root_a.mkdir(parents=True)
        root_b.mkdir(parents=True)
        fixtures.build_files(
            {
                'alpha-1.0.dist-info': {
                    'METADATA': 'Name: alpha\nVersion: 1.0\n',
                    'entry_points.txt': '[plugins]\nonly_a = a_mod:run\n',
                },
                'a_mod.py': 'def run():\n    return "a"\n',
            },
            root_a,
        )
        fixtures.build_files(
            {
                'beta-1.0.dist-info': {
                    'METADATA': 'Name: beta\nVersion: 1.0\n',
                    'entry_points.txt': '[plugins]\nonly_b = b_mod:run\n',
                },
                'b_mod.py': 'def run():\n    return "b"\n',
            },
            root_b,
        )
        roster = PluginRoster([root_a, root_b], group='plugins')
        assert roster.paths == (root_a.resolve(), root_b.resolve())
        assert roster.status() == {'only_a': 'ready', 'only_b': 'ready'}
        # The root directories play the role of site-packages: their modules
        # are importable while the roster itself only reads metadata.
        with self.add_sys_path(root_a), self.add_sys_path(root_b):
            assert entry_points(roster=roster, name='only_a')['only_a'].load()() == 'a'
            assert entry_points(roster=roster, name='only_b')['only_b'].load()() == 'b'

    def test_invalid_paths_raise_value_error(self):
        self.make_dist('plug-1.0.dist-info', lines=['w = m:run'])
        cases = [
            ('empty sequence', [], {}),
            ('plain string', str(self.site_dir), {}),
            ('missing directory', [self.site_dir / 'nope'], {}),
            (
                'a file is not a directory',
                [self.site_dir / 'plug-1.0.dist-info' / 'METADATA'],
                {},
            ),
            ('duplicate resolved', [self.site_dir, str(self.site_dir)], {}),
            ('non-path entry', [12345], {}),
        ]
        for label, paths, kwargs in cases:
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    PluginRoster(paths, group='plugins', **kwargs)
        with self.assertRaises(TypeError):
            PluginRoster([self.site_dir], group=123)

    def test_unparseable_declaration_raises_value_error_at_construction(self):
        bad_texts = {
            'invalid reference': '[plugins]\nworker = not a valid object reference!!\n',
            'line without equals': '[plugins]\nthis is not a declaration\n',
            'invalid declaration in another group': (
                '[other]\nbroken = !!!\n[plugins]\nworker = m:run\n'
            ),
        }
        for label, text in bad_texts.items():
            with self.subTest(label=label), fixtures.tmp_path() as root:
                fixtures.build_files(
                    {
                        'broken-1.0.dist-info': {
                            'METADATA': 'Name: broken\nVersion: 1.0\n',
                            'entry_points.txt': text,
                        },
                    },
                    root,
                )
                with self.assertRaises(ValueError):
                    PluginRoster([root], group='plugins')

    def test_reload_unchanged_table_keeps_old_object_valid(self):
        self.build_tree({
            'rev-1.0.dist-info': {
                'METADATA': 'Name: rev\nVersion: 1.0.0\n',
                'entry_points.txt': '[plugins]\nworker = rev_mod:run\n',
            },
            'rev_mod.py': 'def run():\n    return "v1"\n',
        })
        roster = PluginRoster([self.site_dir], group='plugins')
        old_ep = entry_points(roster=roster, name='worker')['worker']
        assert old_ep.load()() == 'v1'
        roster.reload()
        # Same unique declaration and provenance: the old object stays usable.
        assert old_ep.load()() == 'v1'
        assert roster.status() == {'worker': 'ready'}

    def test_reload_changed_value_revokes_old_object(self):
        self.build_tree({
            'rev-1.0.dist-info': {
                'METADATA': 'Name: rev\nVersion: 1.0.0\n',
                'entry_points.txt': '[plugins]\nworker = rev_a:run\n',
            },
            'rev_a.py': 'def run():\n    return "a"\n',
            'rev_b.py': 'def run():\n    return "b"\n',
        })
        roster = PluginRoster([self.site_dir], group='plugins')
        old_ep = entry_points(roster=roster, name='worker')['worker']
        assert old_ep.load()() == 'a'

        info = self.site_dir / 'rev-1.0.dist-info'
        write_text(info / 'entry_points.txt', '[plugins]\nworker = rev_b:run\n')
        roster.reload()
        assert roster.status() == {'worker': 'ready'}

        with mock.patch(
            'importlib_metadata.import_module',
            side_effect=AssertionError('plugin must not be imported'),
        ):
            with self.assertRaises(RuntimeError):
                old_ep.load()

        new_ep = entry_points(roster=roster, name='worker')['worker']
        assert new_ep.value == 'rev_b:run'
        assert new_ep.load()() == 'b'

    def test_revert_to_same_declaration_does_not_revive_old_object(self):
        self.build_tree({
            'rev-1.0.dist-info': {
                'METADATA': 'Name: rev\nVersion: 1.0.0\n',
                'entry_points.txt': '[plugins]\nworker = rev_a:run\n',
            },
            'rev_a.py': 'def run():\n    return "a"\n',
            'rev_b.py': 'def run():\n    return "b"\n',
        })
        roster = PluginRoster([self.site_dir], group='plugins')
        old_ep = entry_points(roster=roster, name='worker')['worker']
        info = self.site_dir / 'rev-1.0.dist-info'

        write_text(info / 'entry_points.txt', '[plugins]\nworker = rev_b:run\n')
        roster.reload()
        with self.assertRaises(RuntimeError):
            old_ep.load()

        # The exact same declaration comes back in a later table.
        write_text(info / 'entry_points.txt', '[plugins]\nworker = rev_a:run\n')
        roster.reload()
        with self.assertRaises(RuntimeError):
            old_ep.load()
        # A freshly issued object for the returned declaration works.
        fresh_ep = entry_points(roster=roster, name='worker')['worker']
        assert fresh_ep.value == 'rev_a:run'
        assert fresh_ep.load()() == 'a'

    def test_reload_changed_version_revokes_old_object(self):
        self.make_dist(
            'ver-1.0.dist-info',
            version='1.0.0',
            lines=['worker = ver_mod:run'],
        )
        write_text(self.site_dir / 'ver_mod.py', 'def run():\n    return "ver"\n')
        roster = PluginRoster([self.site_dir], group='plugins')
        old_ep = entry_points(roster=roster, name='worker')['worker']
        assert old_ep.load()() == 'ver'

        write_text(
            self.site_dir / 'ver-1.0.dist-info' / 'METADATA',
            'Name: ver\nVersion: 2.0.0\n',
        )
        roster.reload()
        with self.assertRaises(RuntimeError):
            old_ep.load()
        new_ep = entry_points(roster=roster, name='worker')['worker']
        assert new_ep.dist.version == '2.0.0'
        assert new_ep.load()() == 'ver'

    def test_reload_renamed_metadata_directory_revokes_old_object(self):
        info = self.make_dist('mv-1.0.dist-info', lines=['worker = mv_mod:run'])
        write_text(self.site_dir / 'mv_mod.py', 'def run():\n    return "mv"\n')
        roster = PluginRoster([self.site_dir], group='plugins')
        old_ep = entry_points(roster=roster, name='worker')['worker']
        assert old_ep.load()() == 'mv'

        renamed = self.site_dir / 'mv-2.0.dist-info'
        os.rename(info, renamed)
        roster.reload()
        assert roster.status() == {'worker': 'ready'}
        with self.assertRaises(RuntimeError):
            old_ep.load()
        new_ep = entry_points(roster=roster, name='worker')['worker']
        assert str(new_ep.dist._path.resolve()) == str(renamed.resolve())

    def test_reload_to_conflict_revokes_old_object(self):
        self.make_dist('one-1.0.dist-info', lines=['worker = one_mod:run'])
        write_text(self.site_dir / 'one_mod.py', 'def run():\n    return "one"\n')
        roster = PluginRoster([self.site_dir], group='plugins')
        old_ep = entry_points(roster=roster, name='worker')['worker']
        assert old_ep.load()() == 'one'

        self.make_dist(
            'two-2.0.dist-info', lines=['worker = two_mod:run'], version='2.0.0'
        )
        write_text(self.site_dir / 'two_mod.py', 'def run():\n    return "two"\n')
        roster.reload()
        assert roster.status() == {'worker': 'conflict'}
        with self.assertRaises(RuntimeError):
            old_ep.load()
        assert list(entry_points(roster=roster)) == []

    def test_failed_parse_reload_preserves_table_and_old_validity(self):
        self.make_dist('keep-1.0.dist-info', lines=['worker = keep_mod:run'])
        write_text(self.site_dir / 'keep_mod.py', 'def run():\n    return "keep"\n')
        roster = PluginRoster([self.site_dir], group='plugins')
        old_ep = entry_points(roster=roster, name='worker')['worker']
        before = roster.status()

        write_text(
            self.site_dir / 'keep-1.0.dist-info' / 'entry_points.txt',
            '[plugins]\nworker = !!!unparseable!!!\n',
        )
        with self.assertRaises(ValueError):
            roster.reload()
        assert roster.status() == before
        # The old object's admission lineage is untouched.
        assert old_ep.load()() == 'keep'

        # Repairing and reloading the same declaration carries the lineage.
        write_text(
            self.site_dir / 'keep-1.0.dist-info' / 'entry_points.txt',
            '[plugins]\nworker = keep_mod:run\n',
        )
        roster.reload()
        assert old_ep.load()() == 'keep'

    def test_failed_scan_from_vanished_root_preserves_table(self):
        root_a = self.site_dir / 'root-a'
        root_b = self.site_dir / 'root-b'
        root_a.mkdir()
        root_b.mkdir()
        fixtures.build_files(
            {
                'keep-1.0.dist-info': {
                    'METADATA': 'Name: keep\nVersion: 1.0\n',
                    'entry_points.txt': '[plugins]\nworker = keep_mod:run\n',
                },
                'keep_mod.py': 'def run():\n    return "keep"\n',
            },
            root_a,
        )
        roster = PluginRoster([root_a, root_b], group='plugins')
        with self.add_sys_path(root_a):
            old_ep = entry_points(roster=roster, name='worker')['worker']
            assert old_ep.load()() == 'keep'

            shutil.rmtree(root_b)
            with self.assertRaises(ValueError):
                roster.reload()
            assert roster.status() == {'worker': 'ready'}
            assert old_ep.load()() == 'keep'

    def test_status_snapshot_is_independent_of_later_reload(self):
        self.make_dist('snap-1.0.dist-info', lines=['worker = snap_mod:run'])
        roster = PluginRoster([self.site_dir], group='plugins')
        snapshot = roster.status()
        self.make_dist('other-1.0.dist-info', lines=['other = snap_mod:run'])
        roster.reload()
        assert snapshot == {'worker': 'ready'}
        assert roster.status() == {'worker': 'ready', 'other': 'ready'}

    def test_admitted_load_completes_while_reload_swaps_table(self):
        # The old declaration's module blocks briefly at import so the load
        # is already admitted when the table is swapped underneath it.
        write_text(
            self.site_dir / 'slow_plugin.py',
            'import time\ntime.sleep(0.4)\ndef run():\n    return "slow-ok"\n',
        )
        write_text(
            self.site_dir / 'fast_plugin.py', 'def run():\n    return "fast-ok"\n'
        )
        info = self.site_dir / 'queue-1.0.dist-info'
        info.mkdir()
        write_text(info / 'METADATA', 'Name: queue\nVersion: 1.0\n')
        ep_file = info / 'entry_points.txt'
        write_text(ep_file, '[queue]\nworker = slow_plugin:run\n')

        roster = PluginRoster([self.site_dir], group='queue')
        old_ep = entry_points(roster=roster, name='worker')['worker']

        outcome: dict[str, object] = {}

        def load_old() -> None:
            try:
                function = old_ep.load()
                outcome['name'] = function.__name__
                outcome['result'] = function()
            except BaseException as exc:  # pragma: no cover - failure reporting
                outcome['error'] = exc

        worker = threading.Thread(target=load_old)
        worker.start()
        # Let the admission pass and the slow module import enter its sleep.
        time.sleep(0.15)
        write_text(ep_file, '[queue]\nworker = fast_plugin:run\n')
        roster.reload()
        worker.join(timeout=15)

        assert not worker.is_alive()
        assert 'error' not in outcome, outcome.get('error')
        assert outcome['name'] == 'run'
        assert outcome['result'] == 'slow-ok'
        # The swapped table revokes the old object for any later admission.
        with self.assertRaises(RuntimeError):
            old_ep.load()
        new_ep = entry_points(roster=roster, name='worker')['worker']
        assert new_ep.value == 'fast_plugin:run'
        assert new_ep.load()() == 'fast-ok'

    def test_concurrent_reloads_queries_and_loads_are_serialized(self):
        self.build_tree({
            'conc-1.0.dist-info': {
                'METADATA': 'Name: conc\nVersion: 1.0\n',
                'entry_points.txt': '[queue]\nworker = conc_mod:run\n',
            },
            'conc_mod.py': 'def run():\n    return "conc"\n',
        })
        roster = PluginRoster([self.site_dir], group='queue')
        ep = entry_points(roster=roster, name='worker')['worker']
        assert ep.load()() == 'conc'

        errors: list[BaseException] = []
        barrier = threading.Barrier(4)
        stop = threading.Event()
        kwargs = dict(
            roster=roster,
            ep=ep,
            barrier=barrier,
            stop=stop,
            errors=errors,
        )
        threads = [
            threading.Thread(target=_stress_loop, kwargs={'kind': kind, **kwargs})
            for kind in ('reload', 'status', 'query', 'load')
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            time.sleep(0.02)
        stop.set()
        for thread in threads:
            thread.join(timeout=30)

        assert not errors, errors
        assert all(not thread.is_alive() for thread in threads)
        # The unchanged table keeps the original lineage valid throughout.
        assert roster.status() == {'worker': 'ready'}
        assert ep.load()() == 'conc'


if __name__ == '__main__':
    unittest.main()
