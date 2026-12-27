"""Tests for the parse_decls diagnostics hook surface."""
from __future__ import annotations

import ctypes
from types import SimpleNamespace

from ida_pro_mcp.plugin.tools import _decl_hook


class TestDiagnosticsSupported:
    def test_missing_windows_symbol_uses_fallback(self, monkeypatch):
        monkeypatch.setattr(_decl_hook.sys, "platform", "win32")
        monkeypatch.setattr(_decl_hook, "_windows_parse_decls", lambda: _decl_hook._swig_parse_decls)
        assert not _decl_hook.diagnostics_supported()

    def test_only_decodes_matching_string_arguments(self, monkeypatch):
        def parse(_til, _text, printer, _flags):
            text = ctypes.create_string_buffer(b"message")
            printer(b"plain", None)
            printer(b"detail: %s", ctypes.addressof(text))
            printer(b"code %d", 17)
            printer(b"%s", None)
            return 1

        monkeypatch.setattr(ctypes, "CDLL", lambda _: SimpleNamespace(parse_decls=parse))
        parser = _decl_hook._windows_parse_decls.__wrapped__()
        errors, messages = parser("bad", 0)
        assert errors == 1
        assert messages[:2] == ["plain", "detail: message"]
        assert "unsupported" in messages[2] and messages[3] == "(null)"


class TestSwigFallback:
    def test_returns_empty_messages(self, monkeypatch):
        # Stub the parse function so we don't need the real IDA.
        monkeypatch.setattr(
            _decl_hook.ida_typeinf, "parse_decls", lambda *a, **kw: 0
        )
        errors, messages = _decl_hook._swig_parse_decls("typedef int x;", 0)
        assert errors == 0
        assert messages == []
