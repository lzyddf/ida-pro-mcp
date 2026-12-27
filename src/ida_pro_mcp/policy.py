"""Shared tool permission groups and discovery profiles. No SDK dependencies."""
from __future__ import annotations

from dataclasses import dataclass

GROUPS = frozenset({"read", "annotate", "types", "patch", "lifecycle", "destructive"})
PROFILES = ("minimal", "analysis", "editing", "full")
CORE = {
    "open_file", "close_file", "list_ida_sessions", "check_connection",
    "read_output", "server_health", "survey_binary", "analyze_function",
    "lookup_functions", "read_bytes", "list_tool_groups", "load_tool_group",
}


def group_for(name: str, *, unsafe: bool = False) -> str:
    if name in {"open_file", "open_macho_analysis", "open_macho_pair", "close_file", "save_database"}:
        return "lifecycle"
    if name == "reanalyse_file":
        return "destructive"
    if name in {"patch_bytes", "patch_address_assembles", "revert_patches", "reanalyse_range"}:
        return "patch"
    if name.startswith("rename_") or name == "set_comment":
        return "annotate"
    return "types" if unsafe else "read"


@dataclass(frozen=True)
class ToolPolicy:
    profile: str = "full"
    read_only: bool = False
    groups: str | None = None

    def __post_init__(self):
        if not isinstance(self.read_only, bool):
            raise ValueError("read_only must be a boolean")
        if self.groups is not None and not isinstance(self.groups, str):
            raise ValueError("groups must be a comma-separated string")
        if self.profile not in PROFILES:
            raise ValueError(f"Unknown tool profile {self.profile}")
        if self.groups is not None:
            invalid = self.selected - GROUPS
            if invalid:
                raise ValueError(f"Unknown permission groups: {sorted(invalid)}")

    @property
    def selected(self) -> frozenset[str]:
        if self.groups is None:
            return GROUPS
        return frozenset(group.strip() for group in self.groups.split(","))

    def allows(self, name: str, *, unsafe: bool) -> bool:
        group = group_for(name, unsafe=unsafe)
        if self.read_only and group != "read":
            return False
        if self.profile == "analysis" and (unsafe or group not in {"read", "lifecycle"}):
            return False
        if self.profile == "editing" and group == "destructive":
            return False
        return group in self.selected

    def argv(self) -> list[str]:
        args = ["--read-only"] if self.read_only else []
        if self.profile != "full":
            args.extend(["--profile", self.profile])
        if self.groups is not None:
            args.extend(["--groups", self.groups])
        return args
