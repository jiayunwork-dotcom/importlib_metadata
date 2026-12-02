"""
Tests for the read-only install-directory audit API.

These tests build installation trees with the shared fixtures in
``tests/fixtures.py`` (``SiteDir``/``build_files`` and the
``Symlink`` tree marker) and exercise ``audit_install``,
``AuditReport.claims``/``recheck``, the ``audit=`` parameters of
``files`` and ``packages_distributions`` and the
``python -m importlib_metadata.diagnose --audit ROOT`` command.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from importlib_metadata import (
    AuditReport,
    PackageNotFoundError,
    PackagePath,
    audit_install,
    diagnose,
    files,
    packages_distributions,
)

from . import fixtures
from ._path import Symlink


def sha256_digest(data: bytes) -> str:
    """Return a RECORD-style ``sha256=`` digest (unpadded URL-safe Base64)."""
    payload = (
        base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        .rstrip(b'=')
        .decode('ascii')
    )
    return f'sha256={payload}'


def record_row(path: str, data: bytes = b'', digest: str | None = None) -> str:
    return f'{path},{digest if digest is not None else sha256_digest(data)},\n'


SHARED_CONTENT = b'shared module contents\n'
ALPHA_MOD_CONTENT = b'def main():\n    return "alpha"\n'
ALPHA_PKG_INIT = b''
ALPHA_PKG_MOD = b'VALUE = 1\n'
EMPTY_HASH_FILE = b'nothing to check\n'
BETA_ACTUAL = b'beta real contents\n'
BETA_EXPECTED = b'beta contents as recorded (different)\n'
GAMMA_INIT = b'# gamma package\n'


def build_mixed_install(site_dir: pathlib.Path) -> None:
    """Build the shared three-distribution mixed-claim fixture tree."""
    spec: fixtures.FilesSpec = {
        'alpha-1.0.dist-info': {
            'METADATA': 'Name: alpha\nVersion: 1.0\n',
            'RECORD': ''.join([
                record_row('shared.py', SHARED_CONTENT),
                record_row('alpha_mod.py', ALPHA_MOD_CONTENT),
                record_row('alpha_pkg/__init__.py', ALPHA_PKG_INIT),
                record_row('alpha_pkg/mod.py', ALPHA_PKG_MOD),
                'empty_hash.py,,\n',
                record_row('missing.py', b'missing'),
                'adir,,\n',
                record_row('link.py', SHARED_CONTENT),
            ]),
        },
        'beta-2.0.dist-info': {
            'METADATA': 'Name: beta\nVersion: 2.0\n',
            'RECORD': ''.join([
                record_row('shared.py', SHARED_CONTENT),
                record_row('beta_wrong.py', digest=sha256_digest(BETA_EXPECTED)),
            ]),
        },
        'gamma-3.0.dist-info': {
            'METADATA': 'Name: gamma\nVersion: 3.0\n',
            'RECORD': record_row('gamma_pkg/__init__.py', GAMMA_INIT),
        },
        'shared.py': SHARED_CONTENT.decode('ascii'),
        'alpha_mod.py': ALPHA_MOD_CONTENT.decode('ascii'),
        'alpha_pkg': {
            '__init__.py': ALPHA_PKG_INIT.decode('ascii'),
            'mod.py': ALPHA_PKG_MOD.decode('ascii'),
        },
        'empty_hash.py': EMPTY_HASH_FILE.decode('ascii'),
        'beta_wrong.py': BETA_ACTUAL.decode('ascii'),
        'gamma_pkg': {'__init__.py': GAMMA_INIT.decode('ascii')},
        # A claimed directory is not a regular file.
        'adir': {},
        # A claimed symlink must be reported unsafe without being followed.
        'link.py': Symlink('shared.py'),
    }
    fixtures.build_files(spec, site_dir)


EXPECTED_CLAIMS = {
    'shared.py': {'alpha': 'conflict', 'beta': 'conflict'},
    'alpha_mod.py': {'alpha': 'verified'},
    'alpha_pkg/__init__.py': {'alpha': 'verified'},
    'alpha_pkg/mod.py': {'alpha': 'verified'},
    'empty_hash.py': {'alpha': 'unverified'},
    'missing.py': {'alpha': 'missing'},
    'adir': {'alpha': 'unsafe'},
    'link.py': {'alpha': 'unsafe'},
    'beta_wrong.py': {'beta': 'mismatch'},
    'gamma_pkg/__init__.py': {'gamma': 'verified'},
}

EXPECTED_ALPHA_PATHS = [
    'alpha_mod.py',
    'alpha_pkg/__init__.py',
    'alpha_pkg/mod.py',
]

EXPECTED_PACKAGES = {
    'alpha_mod': ['alpha'],
    'alpha_pkg': ['alpha'],
    'gamma_pkg': ['gamma'],
}


def subprocess_env() -> dict[str, str]:
    env = os.environ.copy()
    repo_root = str(pathlib.Path(__file__).resolve().parent.parent)
    env['PYTHONPATH'] = repo_root + os.pathsep + env.get('PYTHONPATH', '')
    return env


class AuditInstallTests(fixtures.SiteDir, unittest.TestCase):
    def audit_mixed(self) -> AuditReport:
        build_mixed_install(self.site_dir)
        return audit_install(self.site_dir)

    def test_audit_returns_report_with_initial_claims(self):
        report = self.audit_mixed()
        assert isinstance(report, AuditReport)
        assert report.root == self.site_dir
        assert report.names() == ('alpha', 'beta', 'gamma')
        assert report.claims() == EXPECTED_CLAIMS

    def test_claims_returns_independent_snapshot(self):
        report = self.audit_mixed()
        snapshot = report.claims()
        snapshot['shared.py']['alpha'] = 'tampered'
        snapshot['added/path.py'] = {'alpha': 'verified'}
        assert report.claims() == EXPECTED_CLAIMS

    def test_files_audit_lists_only_verified_package_paths(self):
        report = self.audit_mixed()
        alpha_files = files('alpha', audit=report)
        assert all(isinstance(path, PackagePath) for path in alpha_files)
        assert [str(path) for path in alpha_files] == EXPECTED_ALPHA_PATHS
        # Verified paths carry their RECORD sha256 hash.
        assert alpha_files[0].hash is not None
        assert alpha_files[0].hash.mode == 'sha256'
        assert (
            alpha_files[0].hash.value
            == sha256_digest(ALPHA_MOD_CONTENT).partition('=')[2]
        )
        # The attached distribution locates the real file for callers that
        # want to read the verified content.
        assert alpha_files[0].locate().read_bytes() == ALPHA_MOD_CONTENT
        # beta has no uniquely-matching claim (shared is conflict, the rest
        # mismatch); gamma only contributes its package init.
        assert files('beta', audit=report) == []
        gamma_files = files('gamma', audit=report)
        assert [str(path) for path in gamma_files] == ['gamma_pkg/__init__.py']

    def test_files_audit_name_normalization_and_missing(self):
        report = self.audit_mixed()
        # Lookups accept the same normalization as distribution discovery.
        assert [str(p) for p in files('ALPHA', audit=report)] == EXPECTED_ALPHA_PATHS
        with self.assertRaises(PackageNotFoundError) as ctx:
            files('does-not-exist', audit=report)
        assert ctx.exception.name == 'does-not-exist'

    def test_packages_distributions_from_audit(self):
        report = self.audit_mixed()
        assert packages_distributions(audit=report) == EXPECTED_PACKAGES
        # Without the audit argument the historical environment scan is used
        # and the signature remains callable with no arguments.
        assert isinstance(packages_distributions(), dict)

    def test_audit_queries_do_not_read_disk(self):
        report = self.audit_mixed()
        with (
            mock.patch.object(os, 'lstat', side_effect=AssertionError('lstat')),
            mock.patch.object(os, 'listdir', side_effect=AssertionError('listdir')),
            mock.patch.object(
                pathlib.Path, 'read_bytes', side_effect=AssertionError('read_bytes')
            ),
            mock.patch.object(
                pathlib.Path, 'read_text', side_effect=AssertionError('read_text')
            ),
        ):
            alpha_files = files('alpha', audit=report)
            mapping = packages_distributions(audit=report)
        assert [str(p) for p in alpha_files] == EXPECTED_ALPHA_PATHS
        assert mapping == EXPECTED_PACKAGES

    def test_recheck_recomputes_and_commits_batch(self):
        report = self.audit_mixed()
        before = report.claims()
        alpha_mod = self.site_dir / 'alpha_mod.py'

        alpha_mod.write_text('changed alpha content\n', encoding='utf-8')
        self.assertIsNone(report.recheck('alpha_mod.py'))
        assert report.claims()['alpha_mod.py'] == {'alpha': 'mismatch'}
        # Previously returned snapshots keep their original values.
        assert before['alpha_mod.py'] == {'alpha': 'verified'}

        # Restoring the original content and rechecking verifies again;
        # files may change freely between recheck calls.
        alpha_mod.write_bytes(ALPHA_MOD_CONTENT)
        report.recheck('alpha_mod.py')
        assert report.claims()['alpha_mod.py'] == {'alpha': 'verified'}

        # A multi-path batch takes effect together.
        init_file = self.site_dir / 'alpha_pkg' / '__init__.py'
        mod_file = self.site_dir / 'alpha_pkg' / 'mod.py'
        init_file.write_text('# changed\n', encoding='utf-8')
        mod_file.write_text('VALUE = 2\n', encoding='utf-8')
        report.recheck('alpha_pkg/__init__.py', 'alpha_pkg/mod.py')
        claims = report.claims()
        assert claims['alpha_pkg/__init__.py'] == {'alpha': 'mismatch'}
        assert claims['alpha_pkg/mod.py'] == {'alpha': 'mismatch'}

    def test_recheck_validation_is_atomic(self):
        report = self.audit_mixed()
        before = report.claims()
        (self.site_dir / 'alpha_mod.py').write_text('changed\n', encoding='utf-8')

        with self.assertRaises(ValueError):
            report.recheck()
        with self.assertRaises(ValueError):
            report.recheck('not-a-known-path.py')
        with self.assertRaises(ValueError):
            report.recheck('alpha_mod.py', 'not-a-known-path.py')
        # The failed mixed batch must not have applied the recomputation.
        assert report.claims() == before

    def test_recheck_uses_the_first_manifest_snapshot(self):
        report = self.audit_mixed()
        # Corrupt the on-disk RECORD after the initial audit; recheck must
        # keep using the manifest captured by audit_install.
        record = self.site_dir / 'alpha-1.0.dist-info' / 'RECORD'
        record.write_text('this is not a valid RECORD\n', encoding='utf-8')
        report.recheck('alpha_mod.py')
        assert report.claims()['alpha_mod.py'] == {'alpha': 'verified'}

    def test_recheck_concurrent_calls_are_serialized(self):
        count = 12
        names = [f'conc_mod_{i}.py' for i in range(count)]
        spec: fixtures.FilesSpec = {
            'conc-1.0.dist-info': {
                'METADATA': 'Name: conc\nVersion: 1.0\n',
                'RECORD': ''.join(
                    record_row(name, f'content-{i}\n'.encode())
                    for i, name in enumerate(names)
                ),
            },
        }
        for i, name in enumerate(names):
            spec[name] = f'content-{i}\n'
        fixtures.build_files(spec, self.site_dir)
        report = audit_install(self.site_dir)
        assert all(report.claims()[name]['conc'] == 'verified' for name in names)

        errors: list[BaseException] = []
        barrier = threading.Barrier(6)
        stop = threading.Event()

        def worker() -> None:
            try:
                barrier.wait(timeout=10)
                while not stop.is_set():
                    report.recheck(*names)
            except BaseException as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()

        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            for i, name in enumerate(names):
                target = self.site_dir / name
                target.write_text(f'content-{i}-changed\n', encoding='utf-8')
                target.write_text(f'content-{i}\n', encoding='utf-8')

        stop.set()
        for thread in threads:
            thread.join(timeout=30)

        assert not errors, errors
        assert all(not thread.is_alive() for thread in threads)
        report.recheck(*names)
        claims = report.claims()
        assert all(claims[name]['conc'] == 'verified' for name in names)

    def test_invalid_manifests_raise_valueerror(self):
        cases = [
            (
                'duplicate distribution names',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\nVersion: 1.0\n',
                        'RECORD': 'a.py,,\n',
                    },
                    'alpha-2.0.dist-info': {
                        'METADATA': 'Name: alpha\nVersion: 2.0\n',
                        'RECORD': 'b.py,,\n',
                    },
                },
            ),
            (
                'duplicate path within one RECORD',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'a.py,,\na.py,,\n',
                    },
                    'a.py': 'x',
                },
            ),
            (
                'empty path segment',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'foo//bar.py,,\n',
                    },
                },
            ),
            (
                'leading dot segment',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': './foo.py,,\n',
                    },
                },
            ),
            (
                'inner dot segment',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'foo/./bar.py,,\n',
                    },
                },
            ),
            (
                'parent segment inside',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'foo/../bar.py,,\n',
                    },
                },
            ),
            (
                'parent segment at start',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': '../bar.py,,\n',
                    },
                },
            ),
            (
                'absolute path',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': '/abs/bar.py,,\n',
                    },
                },
            ),
            (
                'trailing slash',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'foo/,,\n',
                    },
                },
            ),
            (
                'wrong digest algorithm',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'a.py,md5=abc,\n',
                    },
                    'a.py': 'x',
                },
            ),
            (
                'empty sha256 payload',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'a.py,sha256=,\n',
                    },
                    'a.py': 'x',
                },
            ),
            (
                'padded base64',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'a.py,sha256=abc=,\n',
                    },
                    'a.py': 'x',
                },
            ),
            (
                'illegal base64 characters',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'a.py,sha256=!!!,\n',
                    },
                    'a.py': 'x',
                },
            ),
            (
                'lowercase requirement',
                {
                    'alpha-1.0.dist-info': {
                        'METADATA': 'Name: alpha\n',
                        'RECORD': 'a.py,SHA256=abc,\n',
                    },
                    'a.py': 'x',
                },
            ),
        ]
        for label, spec in cases:
            with self.subTest(label=label):
                with fixtures.tmp_path() as root:
                    fixtures.build_files(spec, root)
                    with self.assertRaises(ValueError):
                        audit_install(root)

    def test_scan_only_direct_dist_info_with_record(self):
        with fixtures.tmp_path() as root:
            fixtures.build_files(
                {
                    # dist-info without RECORD is ignored.
                    'no-record-1.0.dist-info': {'METADATA': 'Name: no-record\n'},
                    # egg-info is outside the audit scope.
                    'legacy.egg-info': {'PKG-INFO': 'Name: legacy\n'},
                    # unrelated directory.
                    'some-dir': {'file.txt': 'data'},
                    'beta-1.0.dist-info': {
                        'METADATA': 'Name: beta\nVersion: 1.0\n',
                        'RECORD': 'b.py,,\n',
                    },
                    'b.py': 'b',
                },
                root,
            )
            report = audit_install(root)
            assert report.names() == ('beta',)
            assert report.claims() == {'b.py': {'beta': 'unverified'}}

    def test_empty_root(self):
        with fixtures.tmp_path() as root:
            report = audit_install(root)
            assert report.claims() == {}
            assert packages_distributions(audit=report) == {}
            with self.assertRaises(PackageNotFoundError):
                files('anything', audit=report)
            with self.assertRaises(ValueError):
                report.recheck()

    def test_diagnose_audit_command_in_process(self):
        report = self.audit_mixed()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            diagnose.run(['--audit', str(self.site_dir)])
        assert json.loads(buffer.getvalue()) == report.claims()

    def test_diagnose_audit_command_subprocess(self):
        report = self.audit_mixed()
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                '--audit',
                str(self.site_dir),
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == report.claims()

    def test_diagnose_audit_equals_form_subprocess(self):
        self.audit_mixed()
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                f'--audit={self.site_dir}',
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == audit_install(self.site_dir).claims()

    def test_diagnose_without_audit_keeps_legacy_output(self):
        proc = subprocess.run(
            [sys.executable, '-m', 'importlib_metadata.diagnose'],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert 'Inspecting' in proc.stdout
        # The legacy command never emits the audit JSON envelope.
        assert not proc.stdout.lstrip().startswith('{')

    def test_diagnose_run_without_arguments_uses_legacy_behavior(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            diagnose.run()
        assert 'Inspecting' in buffer.getvalue()


class AuditFixtureIntegrationTests(fixtures.DistInfoPkg, unittest.TestCase):
    """Audit the concrete install-tree fixture from tests/fixtures.py."""

    def test_audit_existing_install_fixture(self):
        report = audit_install(self.site_dir)
        # DistInfoPkg's RECORD carries the placeholder digest "sha256=abc",
        # which is syntactically valid but does not match mod.py.
        assert report.claims() == {'mod.py': {'distinfo-pkg': 'mismatch'}}

    def test_files_default_path_still_uses_discovery(self):
        assert [path.name for path in files('distinfo-pkg')] == ['mod.py']
        report = audit_install(self.site_dir)
        # No claim is uniquely verified in the placeholder fixture.
        assert files('distinfo-pkg', audit=report) == []
        with self.assertRaises(PackageNotFoundError):
            files('other-dist', audit=report)

    def test_diagnose_audit_on_fixture_subprocess(self):
        report = audit_install(self.site_dir)
        proc = subprocess.run(
            [
                sys.executable,
                '-m',
                'importlib_metadata.diagnose',
                '--audit',
                str(self.site_dir),
            ],
            capture_output=True,
            text=True,
            env=subprocess_env(),
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == report.claims()


if __name__ == '__main__':
    unittest.main()
