=========================
Plugin Rosters and Reload
=========================

A service may hand plugin entry points to a background queue and later need
to change which plugins are eligible to run -- for example when a plugin is
retired. Jobs that have not started loading must not be able to start the
retired plugin, while entry points whose declaration is unchanged may keep
working even after a roster swap.

:class:`~importlib_metadata.PluginRoster` provides a reloadable, read-only
view of the entry points of **one group** across a fixed sequence of
directories. It never imports a plugin while reading, querying or reloading.

Scanning rules
--------------

``PluginRoster(paths, *, group)`` reads the roster once at construction:

- ``paths`` is a non-empty sequence of directories. Each path is resolved to
  an absolute path and the resolved paths must be pairwise distinct
  (``/opt/site`` and ``/opt/site/`` or two links to the same directory are
  duplicates).
- Each directory's **direct** ``*.dist-info`` children are scanned for
  ``entry_points.txt``. The file is parsed with the same entry-point syntax
  as the ordinary :func:`~importlib_metadata.entry_points` API (sections,
  ``name = module:attr [extras]`` and the same value validation).
- Only declarations in the requested ``group`` are considered.
- For every entry name in that group:
  - exactly one declaration is recorded as ``ready``;
  - two or more declarations are recorded as ``conflict``.

  Declarations are counted individually, so two identical lines -- even
  from the same distribution and with the same declared value -- make the
  name ``conflict``.
- :meth:`~importlib_metadata.PluginRoster.status` returns an independent
  ``{entry name: 'ready' | 'conflict'}`` dictionary; mutating it never
  affects the roster.

An invalid directory (missing, not a directory, or duplicated after
resolution), an error reading a metadata file, or an entry-point declaration
that cannot be parsed raises :class:`ValueError`. A ``.dist-info`` without an
``entry_points.txt`` simply declares nothing.

Reload and failure atomicity
----------------------------

``roster.reload()`` re-reads the **same group** from the **same resolved
directories** and publishes the new table atomically. The new table is fully
scanned before the committed table is touched, so if scanning or parsing
fails:

- :class:`ValueError` propagates to the caller;
- the previous status mapping stays in force;
- entry-point objects already handed out keep their previous validity.

The set of scanned directories never changes for the lifetime of a roster;
only their contents are re-read.

Selecting entry points
----------------------

Pass the roster to :func:`~importlib_metadata.entry_points` together with
the usual filters:

.. code-block:: python

    from importlib_metadata import PluginRoster, entry_points

    roster = PluginRoster(['/opt/app/site-packages', '/opt/app/plugins'],
                          group='my_service.plugins')
    roster.status()
    # {'worker': 'ready', 'scheduler': 'conflict'}

    for ep in entry_points(roster=roster):
        job_queue.submit(ep)

    # Filters work exactly as with the environment-wide scan:
    worker = entry_points(roster=roster, name='worker')['worker']

Only ``ready`` names are returned; a ``conflict`` name has no selectable
entry point until a later reload makes it unique again. The returned objects
are ordinary :class:`~importlib_metadata.EntryPoint` instances with their
distribution attached, but they additionally carry an admission guard.

Validity of old entry-point objects
-----------------------------------

After a successful reload, an entry-point object issued by an earlier table
remains usable **only if** all of the following hold for its name in the new
table:

1. the name still has exactly one declaration (it is ``ready``);
2. the absolute path of its metadata directory is unchanged;
3. the distribution version is unchanged;
4. the declared value (for example ``pkg.mod:func``) is unchanged.

When all four hold, the old object keeps working and may be loaded with
:meth:`~importlib_metadata.EntryPoint.load` as usual. Every other old object
is invalidated **immediately** when the new table is committed. Invalidation is
permanent for that object: even if the exact same declaration appears again
in a still later reload, the old object stays invalid while a freshly queried
object for the returned declaration works.

Before importing anything, ``EntryPoint.load()`` asks the roster for an
admission decision. An invalid object raises :class:`RuntimeError` and the
plugin module is never imported:

.. code-block:: python

    roster.reload()  # the 'worker' plugin was retired or replaced

    try:
        worker.load()
    except RuntimeError:
        # The queued job is dropped or rescheduled; the retired plugin is
        # never imported.
        ...

Concurrency
-----------

Reloads, status/entry-point queries and load admissions are serialized by
one lock, so they have a linearizable order consistent with real time. The
admission decision is the only part of ``load()`` that holds the roster
lock; once an load has been admitted, its import and object resolution run
without the lock. A reload swaps the table without waiting for already
admitted plugin loads to finish, so a long-running plugin import never
blocks a roster change and vice versa.

Interface
---------

.. autoclass:: importlib_metadata.PluginRoster
   :members:
   :show-inheritance:

.. autofunction:: importlib_metadata.entry_points

The status values are available as the module constants
``ROSTER_STATUS_READY`` (``'ready'``) and ``ROSTER_STATUS_CONFLICT``
(``'conflict'``).

Command line
------------

Before deploying a roster-based service, the same initial state can be
inspected from the command line:

.. code-block:: console

    $ python -m importlib_metadata.diagnose --plugin-roster \
        my_service.plugins /opt/app/site-packages /opt/app/plugins
    {
      "worker": "ready",
      "scheduler": "conflict"
    }

The option takes ``GROUP`` followed by one or more ``ROOT`` directories and
prints the JSON returned by ``PluginRoster(roots, group=group).status()`` --
the exact initial state the service will use. Any error (an invalid
directory, an unreadable file or an unparseable declaration) prints an error
to standard error and exits with status ``2``. The forms
``--plugin-roster GROUP ROOT ...`` and the in-process
``diagnose.run(['--plugin-roster', GROUP, ROOT, ...])`` use the same code
path.

Omitting ``--plugin-roster`` keeps the original diagnostic behavior (and
``--audit ROOT`` remains available); the ``roster=`` parameter of
:func:`~importlib_metadata.entry_points` is likewise optional and defaults
to the historical environment scan.

Example: a queue that survives plugin rotation
----------------------------------------------

.. code-block:: python

    import threading
    from importlib_metadata import PluginRoster, entry_points

    roster = PluginRoster(['/opt/app/site-packages'], group='jobs')

    def dispatch(ep):
        # Admission happens inside ep.load(); a retired ep raises
        # RuntimeError before its plugin is imported.
        try:
            task = ep.load()
        except RuntimeError:
            return  # roster changed: drop the stale queued job
        task.run()

    # Hand the current ready entry points to a background queue.
    queue.put_many(entry_points(roster=roster))

    # A deployment rotates the plugin directories and rewrites
    # entry_points.txt; the operator asks the roster to re-read.
    roster.reload()

    # New jobs should be enqueued from the new table; jobs already queued
    # with old objects are admitted or rejected at load time.
    queue.put_many(entry_points(roster=roster))
