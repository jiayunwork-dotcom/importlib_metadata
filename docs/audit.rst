=========================
Auditing Mixed Installs
=========================

When several distributions are installed into the same directory (for
example a shared ``site-packages`` used by two environments), two
``RECORD`` manifests may claim the same file. ``audit_install`` performs a
read-only verification of such a directory and reports, for every claimed
path and every claiming distribution, whether the claim is safe and the
recorded digest matches the current content.

The audit only considers ``*.dist-info`` directories that are direct
children of the given root and contain a ``RECORD`` file. The distribution
name is taken from the ``Name`` header of the corresponding ``METADATA``
and the names must be distinct. Manifests are validated up front:

- paths must be relative POSIX paths with no empty segments and no
  ``.`` or ``..`` segments;
- a path may not appear twice in the same ``RECORD``;
- the digest column must be empty or ``sha256=`` followed by unpadded
  URL-safe Base64;
- the length (size) column is ignored.

Any violation raises :class:`ValueError`.

Interface
---------

.. autofunction:: importlib_metadata.audit_install

The returned report exposes the claims and supports re-verification:

.. autoclass:: importlib_metadata.AuditReport
   :members:

Each claim is reported with one of the following statuses:

``unsafe``
    The path traverses a symbolic link (in any component) or the path
    exists but is not a regular file.

``missing``
    The path (or one of its components) does not exist.

``unverified``
    The ``RECORD`` row has an empty digest column.

``mismatch``
    The recorded ``sha256`` digest does not match the file content.

``verified``
    Exactly one manifest's digest matches the current content.

``conflict``
    Two or more manifests' digests match the same path; every matching
    claim for that path is marked ``conflict``.

The audit-aware query functions accept the report as ``audit=`` and use
only the ``verified`` entries captured by the report; neither query reads
the file system:

.. autofunction:: importlib_metadata.files
.. autofunction:: importlib_metadata.packages_distributions

Example
-------

Given an install directory ``/opt/app/site-packages`` containing
``alpha-1.0.dist-info`` and ``beta-2.0.dist-info`` whose ``RECORD`` files
both list ``shared.py`` with the same correct digest:

.. code-block:: python

    from importlib_metadata import audit_install, files, packages_distributions

    report = audit_install('/opt/app/site-packages')
    report.claims()
    # {
    #   'shared.py': {'alpha': 'conflict', 'beta': 'conflict'},
    #   'alpha_mod.py': {'alpha': 'verified'},
    #   ...
    # }

    # Only alpha's uniquely verified PackagePaths are returned.
    files('alpha', audit=report)

    # Top-level import names inferred from those verified paths only.
    packages_distributions(audit=report)
    # {'alpha_mod': ['alpha'], 'alpha_pkg': ['alpha'], 'gamma_pkg': ['gamma']}

After files change on disk, re-verify the named paths. The batch is
validated and committed atomically, and only the named files are read:

.. code-block:: python

    report.recheck('alpha_mod.py', 'alpha_pkg/__init__.py')
    report.claims()

Calling ``recheck()`` without paths or with a path unknown to the report
raises :class:`ValueError` and leaves the report unchanged.

Command line
------------

The initial claims can be printed as JSON from the command line:

.. code-block:: console

    $ python -m importlib_metadata.diagnose --audit /opt/app/site-packages
    {
      "alpha_mod.py": {
        "alpha": "verified"
      },
      "shared.py": {
        "alpha": "conflict",
        "beta": "conflict"
      }
    }

The ``--audit ROOT`` option accepts both ``--audit ROOT`` and
``--audit=ROOT`` forms. Omitting ``--audit`` keeps the original diagnostic
behavior of inspecting every directory on ``sys.path``.
