import argparse
import json
import sys

from . import Distribution, PluginRoster, audit_install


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


def plugin_roster(group, roots):
    """Build the initial plugin roster and print its status mapping as JSON."""
    roster = PluginRoster(list(roots), group=group)
    json.dump(roster.status(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write('\n')


class _DiagnoseHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Render the roster option's placeholder as ``GROUP ROOT [ROOT ...]``.

    ``nargs='+'`` normally duplicates a string metavar once with the
    ``[... ...]`` repetition marker; the roster option has a bespoke
    GROUP-then-ROOTS shape, so format its arguments explicitly.
    """

    def _format_args(self, action, default_metavar):
        if action.dest == 'plugin_roster':
            return 'GROUP ROOT [ROOT ...]'
        return super()._format_args(action, default_metavar)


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
        description='Inspect distributions on sys.path, audit an install directory, or inspect a plugin roster.',
        formatter_class=_DiagnoseHelpFormatter,
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        '--audit',
        metavar='ROOT',
        default=None,
        help=(
            'audit the .dist-info manifests directly under ROOT and print '
            'the initial claims as JSON'
        ),
    )
    mode.add_argument(
        '--plugin-roster',
        nargs='+',
        metavar='GROUP ROOT [ROOT ...]',
        default=None,
        help=(
            'read the entry_points.txt files of the direct .dist-info '
            'directories under each ROOT for GROUP and print the same '
            'initial status() mapping as JSON; errors exit with code 2'
        ),
    )
    args = parser.parse_args(_default_argv() if argv is None else argv)
    if args.plugin_roster is not None:
        values = args.plugin_roster
        group, roots = values[0], values[1:]
        if not roots:
            parser.error('--plugin-roster requires GROUP followed by at least one ROOT')
        try:
            plugin_roster(group, roots)
        except ValueError as exc:
            print(f'error: {exc}', file=sys.stderr)
            raise SystemExit(2) from exc
        return
    if args.audit is not None:
        audit(args.audit)
        return
    for path in sys.path:
        inspect(path)


if __name__ == '__main__':
    run()
