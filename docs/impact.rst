=====================================
Effective Discovery and Impact Triage
=====================================

When several directories share a ``sys.path`` (for example a virtual
environment layered over a base installation), a newer copy of a
distribution may shadow an older one installed earlier on the path.
While triaging the impact of a patch it is often necessary to know
which applications would still resolve to a specific version of a
distribution if one of the directories temporarily went offline.

``Distribution.discover(path=paths, effective=True)`` applies the
effective selection directly: for every distribution it returns only
the copy found in the earliest directory of ``paths``. ``paths`` must
be a non-empty ordered list of existing, distinct directories.
Distribution names are compared case-insensitively with runs of
dashes, underscores and dots collapsed to a single dash; two copies of
one distribution in the same directory (or an invalid directory list)
raise :class:`ValueError`.

.. code-block:: python

    from importlib_metadata import Distribution

    list(Distribution.discover(path=['/env/lib', '/base/lib'], effective=True))

Interface
---------

.. autofunction:: importlib_metadata.diagnose.capture_impact

The capture scans every copy (including shadowed ones) exactly once.
Dependencies keep only the distribution name — version constraints and
requested extras are ignored — and environment markers are evaluated
against the environment at capture time with ``extra`` bound to the
empty string. Declarations that cannot be parsed raise
:class:`ValueError`. Queries on the returned view never read the file
system again:

.. autoclass:: importlib_metadata.diagnose.ImpactView
   :members:

``view.impact(name, version, optional=...)`` considers every layout in
which the optional directories (given as zero-based indices into the
captured ``paths``) independently stay online or go offline; the
copies of one directory always stay or go offline together. In each
layout the effective copy of every distribution is selected per the
rules above and only the dependencies of the selected copies are
followed. A distribution is affected in a layout when it reaches the
target through at least one dependency edge and the selected target
copy's version string equals ``version``; cycles alone do not produce
impact. Every captured distribution except the target is reported,
keyed by normalized name:

``always``
    The distribution reaches ``name == version`` in every layout.

``sometimes``
    The distribution reaches ``name == version`` in some but not all
    layouts.

``never``
    The distribution never reaches ``name == version``.

The layouts are evaluated symbolically rather than by rebuilding each
of the 2**n layouts one by one, so queries stay fast even with many
optional directories.

Example
-------

Given ``/env`` holding ``app 1.0`` (which requires ``lib``) and
``lib 2.0``, and ``/base`` holding ``lib 1.0``:

.. code-block:: python

    from importlib_metadata import diagnose

    view = diagnose.capture_impact(['/env', '/base'])
    view.impact('lib', '1.0', optional=(0,))
    # {'app': 'sometimes'} — app uses lib 1.0 only in the layout where
    # /env (and with it lib 2.0) is offline.
    view.impact('lib', '2.0')
    # {'app': 'always'}

Command line
------------

The same analysis is available from the command line; ``--optional``
may be repeated to mark several ROOT directories (by zero-based index)
as able to go offline:

.. code-block:: console

    $ python -m importlib_metadata.diagnose --impact lib 1.0 /env /base --optional 0
    {
      "app": "sometimes"
    }

Invalid arguments or metadata (for example an unknown ``--optional``
index, a missing ROOT directory or an unparseable requirement
declaration) are reported on stderr and exit with status 2. Omitting
``--impact`` keeps the original diagnostic behaviors (``--audit ROOT``
and the ``sys.path`` inspection).
