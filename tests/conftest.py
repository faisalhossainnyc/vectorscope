"""
Pytest configuration for the Threat Intelligence RAG test suite.

Stubs out heavy optional dependencies (chromadb, sentence_transformers,
requests) so unit tests that don't touch the DB or network can run without
the full production environment installed.

Tests that DO need these packages (integration tests, eval harness) should
be marked with @pytest.mark.integration and run separately with the full
stack available.
"""

import sys
import types


def _make_stub(name: str) -> types.ModuleType:
    """Return a minimal stub module that absorbs attribute access silently."""
    mod = types.ModuleType(name)
    mod.__spec__ = None

    class _Anything:
        """Absorbs any attribute or call."""
        def __getattr__(self, item):
            return _Anything()
        def __call__(self, *args, **kwargs):
            return _Anything()
        def __iter__(self):
            return iter([])

    mod.__getattr__ = lambda name: _Anything()
    return mod


# Only stub if the real packages are not installed — this way the stubs don't
# shadow real packages when running in the full production environment.
for _pkg in ("chromadb", "chromadb.utils", "chromadb.utils.embedding_functions",
             "sentence_transformers",
             "mitreattack", "mitreattack.stix20"):
    if _pkg not in sys.modules:
        try:
            __import__(_pkg)
        except ModuleNotFoundError:
            sys.modules[_pkg] = _make_stub(_pkg)
