#!/usr/bin/env python3
"""Conservative, offline text classifier and reject-and-decide gate for v4.

Pure Python standard library only (no network libraries, no AI calls).
Every ambiguous or missing statement defaults conservatively to UNKNOWN.
"""

import re
import urllib.parse
from typing import Dict, List, Tuple

from v4.models import ProgramInfo

# Explicit tri-state classification constants
IN_SCOPE = "IN_SCOPE"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
UNKNOWN = "UNKNOWN"

AUTOMATION_ALLOWED = "AUTOMATION_ALLOWED"
AUTOMATION_PROHIBITED = "AUTOMATION_PROHIBITED"

REWARD_YES = "REWARD_YES"
REWARD_NO = "REWARD_NO"

# Matches exact hostnames or wildcard domains (e.g. app.example.com, *.example.com)
_DOMAIN_PATTERN_RE = re.compile(
    r"(?<![a-z0-9.*-])(\*\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
    r"|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?![a-z0-9-])",
    re.IGNORECASE,
)

# Section headers / line markers distinguishing out-of-scope from in-scope entries
_OOS_HEADER_RE = re.compile(r"^\s*(?:#+\s*)?(?:out[- ]of[- ]scope|excluded|not\s+in\s+scope)\b", re.IGNORECASE)
_IN_HEADER_RE = re.compile(r"^\s*(?:#+\s*)?(?:in[- ]scope|eligible\s+(?:assets|domains|targets)|targets?)\b", re.IGNORECASE)
_OOS_INLINE_RE = re.compile(r"\b(?:out[- ]of[- ]scope|excluded|not\s+in\s+scope|except)\b", re.IGNORECASE)

# Prohibition phrases checked FIRST — always win over any allowed keyword
_AUTOMATION_PROHIBITION_RES = (
    re.compile(
        r"\b(?:no|not|never|without)\s+(?:any\s+)?(?:automated|automatic|auto)"
        r"(?:\s+\w+){0,2}\s*(?:testing|scanning|scanners?|tools?|requests?|traffic|probes?)?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:automated|automatic|auto)(?:\s+\w+){0,3}\s+(?:is|are|be|will\s+be)?\s*"
        r"(?:strictly\s+)?(?:prohibited|forbidden|disallowed|banned|not\s+allowed|"
        r"not\s+permitted|not\s+authorized)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:do\s+not|don't|must\s+not|may\s+not|shall\s+not|cannot|can't)\s+"
        r"(?:use|run|perform|conduct|launch|send)\s+(?:any\s+)?"
        r"(?:automated|automatic|auto|scanners?|scanning)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:prohibit|forbid|ban|disallow)(?:s|ed|ing)?\s+(?:all\s+|any\s+)?"
        r"(?:automated|automatic|auto|scanners?|scanning)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bno\s+(?:vulnerability\s+)?scanners?\b", re.IGNORECASE),
    re.compile(r"\bmanual\s+testing\s+only\b", re.IGNORECASE),
    re.compile(
        r"\bautomated\s+testing\s*:\s*(?:no|false|prohibited|forbidden|disallowed|"
        r"not\s+allowed|not\s+permitted)\b",
        re.IGNORECASE,
    ),
)

_AUTOMATION_ALLOWED_RES = (
    re.compile(
        r"\b(?:automated|automatic)(?:\s+\w+){0,3}\s+(?:is|are)?\s*"
        r"(?:allowed|permitted|authorized|welcome|encouraged|ok|okay)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:allow|permit|authorize)(?:s|ed|ing)?\s+(?:limited\s+|safe\s+|"
        r"read-only\s+|light\s+|low-rate\s+)?(?:automated|automatic)(?:\s+\w+){0,2}\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bautomated\s+testing\s*:\s*(?:yes|true|allowed|permitted|authorized)\b", re.IGNORECASE),
)

# Reward classification (explicit no-reward checked first)
_REWARD_NO_RES = (
    re.compile(
        r"\bno\s+(?:monetary\s+|cash\s+|financial\s+)?(?:reward|bounty|bounties|payout|compensation)s?\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:hall\s+of\s+fame\s+only|recognition\s+only|non-monetary|unpaid)\b", re.IGNORECASE),
    re.compile(r"\bdoes\s+not\s+offer\s+(?:a\s+|any\s+)?(?:reward|bounty|bounties|payout)\b", re.IGNORECASE),
    re.compile(r"\b(?:reward|bounty|bounties|payout)\s*:\s*(?:no|none|false|n/a)\b", re.IGNORECASE),
)

_REWARD_YES_RES = (
    re.compile(r"\$\s*\d[\d,]*(?:\s*-\s*\$?\s*\d[\d,]*)?"),
    re.compile(
        r"\b(?:offers?|provides?|pays?|eligible\s+for)\s+(?:a\s+|monetary\s+|cash\s+|financial\s+)?"
        r"(?:rewards?|bounties?|bounty|payouts?|compensation)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:monetary|cash|financial)\s+(?:reward|bounty|bounties|payout)s?\b", re.IGNORECASE),
    re.compile(r"\b(?:reward|bounty|bounties|payout)\s*:\s*(?:yes|true)\b", re.IGNORECASE),
    re.compile(r"\bbounty\s+range\b|\bpaid\s+(?:bug\s+)?bounty\b", re.IGNORECASE),
)


def extract_target_hostname(target_url: str) -> str:
    """Return normalized lowercase hostname from target_url, or empty string."""
    raw = str(target_url or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return ""
    if parsed.username or parsed.password or "@" in raw:
        return ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host or ".." in host:
        return ""
    return host


def _hostname_matches_pattern(hostname: str, pattern: str) -> bool:
    """Match exact domain or wildcard like *.example.com (never guesses substrings)."""
    host = hostname.strip().lower().rstrip(".")
    pat = pattern.strip().lower().rstrip(".")
    if not host or not pat:
        return False
    if pat.startswith("*."):
        base = pat[2:]
        return bool(base) and host.endswith(f".{base}")
    return host == pat


def _split_scope_patterns(scope_text: str) -> Tuple[List[str], List[str]]:
    """Extract (in_scope_patterns, out_of_scope_patterns) from pasted scope text."""
    in_patterns: List[str] = []
    out_patterns: List[str] = []
    section = "in"

    for raw_line in str(scope_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _OOS_HEADER_RE.match(line):
            section = "out"
        elif _IN_HEADER_RE.match(line):
            section = "in"

        found = [m.group(1).lower() for m in _DOMAIN_PATTERN_RE.finditer(line)]
        if not found:
            continue

        if section == "out" or _OOS_INLINE_RE.search(line):
            out_patterns.extend(found)
        else:
            in_patterns.extend(found)

    return in_patterns, out_patterns


def classify_scope(target_url: str, scope_text: str) -> Tuple[str, str]:
    """Return (IN_SCOPE|OUT_OF_SCOPE|UNKNOWN, short_reason)."""
    hostname = extract_target_hostname(target_url)
    if not hostname:
        return UNKNOWN, "Target URL does not contain a valid hostname."

    if not str(scope_text or "").strip():
        return UNKNOWN, "Scope text is empty."

    in_patterns, out_patterns = _split_scope_patterns(scope_text)
    if not in_patterns and not out_patterns:
        return UNKNOWN, "No explicit domains or wildcard patterns found in scope text."

    for pat in out_patterns:
        if _hostname_matches_pattern(hostname, pat):
            return OUT_OF_SCOPE, f"Target '{hostname}' matches out-of-scope pattern '{pat}'."

    for pat in in_patterns:
        if _hostname_matches_pattern(hostname, pat):
            return IN_SCOPE, f"Target '{hostname}' matches in-scope pattern '{pat}'."

    if in_patterns:
        return OUT_OF_SCOPE, f"Target '{hostname}' did not match any listed in-scope domain/wildcard."
    return UNKNOWN, "Only out-of-scope entries found; cannot confirm target is in scope."


def classify_automation(rules_text: str) -> Tuple[str, str]:
    """Return (AUTOMATION_ALLOWED|AUTOMATION_PROHIBITED|UNKNOWN, short_reason).

    Prohibition phrases (including negations) are checked FIRST and always win
    over any allowed keyword.
    """
    text = str(rules_text or "").strip()
    if not text:
        return UNKNOWN, "Rules text is empty; automation permission unknown."

    for pattern in _AUTOMATION_PROHIBITION_RES:
        match = pattern.search(text)
        if match:
            return AUTOMATION_PROHIBITED, f"Prohibition phrase matched: '{match.group(0).strip()}'."

    for pattern in _AUTOMATION_ALLOWED_RES:
        match = pattern.search(text)
        if match:
            return AUTOMATION_ALLOWED, f"Permission phrase matched: '{match.group(0).strip()}'."

    return UNKNOWN, "No clear statement permitting or prohibiting automated testing."


def classify_reward(reward_text: str) -> Tuple[str, str]:
    """Return (REWARD_YES|REWARD_NO|UNKNOWN, short_reason)."""
    text = str(reward_text or "").strip()
    if not text:
        return UNKNOWN, "Reward text is empty."

    for pattern in _REWARD_NO_RES:
        match = pattern.search(text)
        if match:
            return REWARD_NO, f"No-reward phrase matched: '{match.group(0).strip()}'."

    for pattern in _REWARD_YES_RES:
        match = pattern.search(text)
        if match:
            return REWARD_YES, f"Reward phrase matched: '{match.group(0).strip()}'."

    return UNKNOWN, "No clear statement confirming or ruling out a monetary reward."


def classify_and_decide(info: ProgramInfo) -> Dict[str, str]:
    """Classify program info and apply the exact conservative reject-and-decide rules."""
    hostname = extract_target_hostname(info.target_url)
    scope, scope_reason = classify_scope(info.target_url, info.scope_text)
    automation, auto_reason = classify_automation(info.rules_text)
    reward, reward_reason = classify_reward(info.reward_text)

    if scope == UNKNOWN:
        decision = "REJECT, scope unknown"
        reason = scope_reason
    elif scope == OUT_OF_SCOPE:
        decision = "REJECT, out of scope"
        reason = scope_reason
    elif automation == AUTOMATION_PROHIBITED:
        decision = "manual checklist only, automation prohibited"
        reason = f"{scope_reason} {auto_reason}"
    elif automation == UNKNOWN:
        decision = "manual checklist only, automation status unknown"
        reason = f"{scope_reason} {auto_reason}"
    else:
        decision = "eligible for automated engine"
        reason = f"{scope_reason} {auto_reason} (Reward info: {reward_reason})"

    return {
        "target_hostname": hostname,
        "scope": scope,
        "automation": automation,
        "reward": reward,
        "decision": decision,
        "reason": reason,
    }
