"""Type-resolution regressions that can run without a licensed IDA."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from ida_pro_mcp.plugin import types
from ida_pro_mcp.plugin.errors import IDAError, IDAErrorKind


@pytest.mark.parametrize("name", ["char", "short", "int", "long", "unsigned long int", "long long"])
def test_c_integer_spelling_uses_active_compiler(monkeypatch, name):
    unknown = SimpleNamespace(get_named_type=lambda *args: False)
    monkeypatch.setattr(types.ida_typeinf, "tinfo_t", lambda: unknown)
    monkeypatch.setattr(types, "parse_c_type", lambda declaration: ("parsed", declaration))
    assert types.get_type_by_name(f" {name} ") == ("parsed", name)


def test_fixed_width_alias_keeps_its_width(monkeypatch):
    monkeypatch.setattr(types.ida_typeinf, "tinfo_t", lambda code: code)
    assert types.get_type_by_name("uint32_t") == types.get_type_by_name("DWORD")
    assert types.get_type_by_name("uint32_t") != types.get_type_by_name("uint64_t")


@pytest.mark.parametrize("constructor_raises", [True, False])
def test_parse_decl_accepts_a_populated_unnamed_type(monkeypatch, constructor_raises):
    def construct(*args):
        if args and constructor_raises:
            raise TypeError("This SDK lacks the declaration constructor")
        return SimpleNamespace(empty=lambda: True)

    def parse(tif, _til, decl, _flags):
        assert decl == "unsigned long;"
        tif.empty = lambda: False
        return None

    monkeypatch.setattr(types.ida_typeinf, "tinfo_t", construct)
    monkeypatch.setattr(types.ida_typeinf, "parse_decl", parse)
    assert not types.parse_c_type(" unsigned long; ").empty()


@pytest.mark.parametrize("declaration", [" ", "unknown_type?"])
def test_empty_tinfo_cannot_be_applied(monkeypatch, declaration):
    monkeypatch.setattr(types.ida_typeinf, "tinfo_t", lambda *args: SimpleNamespace(empty=lambda: True))
    monkeypatch.setattr(types.ida_typeinf, "parse_decl", lambda *args: None)
    with pytest.raises(IDAError) as caught:
        types.parse_c_type(declaration)
    assert caught.value.kind == IDAErrorKind.PARSE_FAILED


def test_non_function_declaration_rejected_before_applying_prototype(monkeypatch):
    scalar = SimpleNamespace(empty=lambda: False, is_func=lambda: False)
    monkeypatch.setattr(types.ida_typeinf, "tinfo_t", lambda *args: scalar)
    with pytest.raises(IDAError) as caught:
        types.parse_c_type("int", expect="function")
    assert caught.value.kind == IDAErrorKind.INVALID_INPUT
