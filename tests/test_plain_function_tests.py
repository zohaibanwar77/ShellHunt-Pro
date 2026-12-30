"""Run pytest-style plain test functions under unittest (v5.7.8).

76 tests in older modules are plain ``def test_*`` functions.  The CI
command is ``python -m unittest discover``, which silently skipped
them, so the published test count (methods written) did not match the
count actually run.  This wrapper discovers those functions and runs
every one, supporting the ``tmp_path`` fixture they use.
"""
import contextlib
import importlib
import io
import os
import inspect
import pathlib
import tempfile
import unittest

_MODULES = [
    "test_v42_remediation", "test_v51_zom_feedback",
    "test_v52_quickwins", "test_v53_signatures",
    "test_v54_quarantine_monitor", "test_v57_frontend",
]


def _make_case(module_name, func):
    def run(self):
        params = inspect.signature(func).parameters
        kwargs = {}
        stack = contextlib.ExitStack()
        if "tmp_path" in params:
            kwargs["tmp_path"] = pathlib.Path(
                stack.enter_context(tempfile.TemporaryDirectory()))
        if "capsys" in params:
            buf = io.StringIO()
            stack.enter_context(contextlib.redirect_stdout(buf))
            class _Cap:
                @staticmethod
                def readouterr():
                    class R: pass
                    r = R(); r.out = buf.getvalue(); r.err = ""
                    return r
            kwargs["capsys"] = _Cap()
        if "monkeypatch" in params:
            class _MP:
                @staticmethod
                def delenv(name, raising=True):
                    os.environ.pop(name, None)
                @staticmethod
                def setenv(name, value):
                    os.environ[name] = value
            kwargs["monkeypatch"] = _MP()
        with stack:
            func(**kwargs)
    run.__name__ = func.__name__
    return run


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name in _MODULES:
        mod = importlib.import_module(name)
        cls = type(f"Plain_{name}", (unittest.TestCase,), {})
        for attr in dir(mod):
            if attr.startswith("test_"):
                fn = getattr(mod, attr)
                if callable(fn) and getattr(fn, "__module__", "") == mod.__name__:
                    setattr(cls, attr, _make_case(name, fn))
        suite.addTests(loader.loadTestsFromTestCase(cls))
    return suite
