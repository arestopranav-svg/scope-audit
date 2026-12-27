#!/usr/bin/env python3
"""Data structure for pasted bug bounty program information (stdlib only)."""

from dataclasses import dataclass


@dataclass
class ProgramInfo:
    """Raw user-supplied bug bounty program intake fields."""

    target_url: str
    scope_text: str
    rules_text: str
    reward_text: str


def build_program_info(
    target_url: str,
    scope_text: str,
    rules_text: str,
    reward_text: str,
) -> ProgramInfo:
    """Create a ProgramInfo record from plain Python strings."""
    return ProgramInfo(
        target_url=str(target_url or "").strip(),
        scope_text=str(scope_text or "").strip(),
        rules_text=str(rules_text or "").strip(),
        reward_text=str(reward_text or "").strip(),
    )
