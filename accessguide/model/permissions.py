"""Permission levels on one shared scale, so GitHub and AWS can be compared.

GitHub repo roles, from lowest to highest: read, triage, write, maintain, admin.
"use" is for credentials such as Actions secrets: they are available to
workflows in a repo but do not have a role of their own.
"member" is for membership of an org or a team, which on its own grants
nothing; the repo access it leads to is stored on separate edges.
"""

from __future__ import annotations

LEVEL_RANK: dict[str, int] = {
    "none": 0,
    "use": 1,
    "member": 5,   # membership of an org or a team; access to repos comes through other edges
    "read": 10,
    "triage": 20,
    "write": 30,
    "maintain": 40,
    "admin": 50,
}

# The REST API sometimes reports roles with older names. Map them here.
ALIASES: dict[str, str] = {
    "pull": "read",
    "push": "write",
}


def normalise_level(level: str | None) -> str:
    """Return the shared level name for a GitHub role or permission string."""
    if not level:
        return "none"
    value = level.strip().lower()
    value = ALIASES.get(value, value)
    if value not in LEVEL_RANK:
        # Custom repository roles (an Enterprise feature) are kept as their
        # own name and ranked like write. Phase 2 can resolve the base role.
        return value
    return value


def rank(level: str) -> int:
    """Numeric rank of a level. Unknown custom roles rank like write."""
    return LEVEL_RANK.get(level, LEVEL_RANK["write"])


def level_from_permissions(perms: dict | None) -> str:
    """Highest level from a GitHub `permissions` dict such as
    {"admin": False, "maintain": False, "push": True, "triage": True, "pull": True}.
    """
    if not perms:
        return "none"
    for key, level in (
        ("admin", "admin"),
        ("maintain", "maintain"),
        ("push", "write"),
        ("triage", "triage"),
        ("pull", "read"),
    ):
        if perms.get(key):
            return level
    return "none"


def highest(levels: list[str]) -> str:
    """The highest of several levels. This is how effective access is picked
    when a person has more than one path to the same repo."""
    if not levels:
        return "none"
    return max(levels, key=rank)
