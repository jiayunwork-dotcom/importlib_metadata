import argparse
import json
import sys

from . import Distribution, audit_install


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
        description='Inspect distributions on sys.path or audit an install directory.',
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
    args = parser.parse_args(_default_argv() if argv is None else argv)
    if args.audit is not None:
        audit(args.audit)
        return
    for path in sys.path:
        inspect(path)


if __name__ == '__main__':
    run()
