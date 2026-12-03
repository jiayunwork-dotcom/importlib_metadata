Added effective discovery (``Distribution.discover(..., effective=True)``)
and offline impact analysis (``importlib_metadata.diagnose.capture_impact``
with ``ImpactView.impact`` and the ``python -m importlib_metadata.diagnose
--impact NAME VERSION ROOT ...`` command) for triaging which distributions
still resolve to a given version when path entries go offline.
