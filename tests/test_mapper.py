"""Tests for the JSON to schema mapping rules."""

from accessguide.connectors.github import mapper
from accessguide.model.permissions import highest, level_from_permissions, normalise_level, rank


def test_role_names_and_aliases():
    assert normalise_level("Admin") == "admin"
    assert normalise_level("push") == "write"
    assert normalise_level("pull") == "read"
    assert normalise_level(None) == "none"


def test_permissions_dict_gives_highest_level():
    assert level_from_permissions({"admin": False, "maintain": False, "push": True, "triage": True, "pull": True}) == "write"
    assert level_from_permissions({"pull": True}) == "read"
    assert level_from_permissions({}) == "none"


def test_highest_is_effective_access():
    assert highest(["read", "admin", "write"]) == "admin"
    assert rank("maintain") > rank("write") > rank("triage") > rank("read") > rank("use")


def test_collaborator_level_prefers_role_name():
    assert mapper.collaborator_level({"role_name": "maintain", "permissions": {"push": True}}) == "maintain"
    assert mapper.collaborator_level({"permissions": {"push": True}}) == "write"


def test_collaborator_path():
    direct = {"bob"}
    assert mapper.collaborator_path("alice", "alice", "User", direct) == "owner"
    assert mapper.collaborator_path("bob", "alice", "User", direct) == "direct"
    # In an org repo, someone not on the direct list got access another way.
    assert mapper.collaborator_path("dana", "acme", "Organization", direct) == "indirect"


def test_deploy_key_does_not_keep_key_material():
    ident, e = mapper.deploy_key({"id": 7, "key": "ssh-ed25519 AAAA", "title": "ci", "read_only": False,
                                  "created_at": "2024-01-01T00:00:00Z"}, "alice/app")
    assert "ssh-ed25519" not in str(ident)
    assert e["level"] == "write" and e["path_type"] == "deploy_key"
    assert ident["is_human"] is False


def test_secret_keeps_only_name_and_dates():
    ident, e = mapper.actions_secret({"name": "NPM_TOKEN", "created_at": "2023-01-01T00:00:00Z",
                                      "updated_at": "2023-02-01T00:00:00Z"}, "alice/app")
    assert ident["attrs"] == {"created_at": "2023-01-01T00:00:00Z", "updated_at": "2023-02-01T00:00:00Z"}
    assert e["level"] == "use"


def test_webhook_keeps_only_host():
    summary = mapper.webhook_summary({"id": 1, "active": True, "events": ["push"],
                                      "config": {"url": "https://hooks.example.com/p?token=secret123", "secret": "****"}})
    assert summary["host"] == "hooks.example.com"
    assert "secret123" not in str(summary)
    assert summary["has_secret"] is True


def test_email_invitation_without_account():
    ident, e = mapper.invitation({"id": 9, "invitee": None, "permissions": "read", "created_at": "2026-01-01T00:00:00Z"})
    assert ident["external_id"] == "invite:9"
    assert e["state"] == "pending" and e["level"] == "read"


def test_activity_from_graphql_counts_and_latest():
    data = {"repository": {
        "pullRequests": {"nodes": [
            {"author": {"login": "bob"}, "createdAt": "2025-06-01T00:00:00Z", "reviews": {"nodes": []}},
            {"author": {"login": "bob"}, "createdAt": "2025-05-01T00:00:00Z", "reviews": {"nodes": []}},
            {"author": None, "createdAt": "2025-01-01T00:00:00Z", "reviews": {"nodes": []}},
        ]},
        "issues": {"nodes": []},
    }}
    out = mapper.activity_from_graphql(data)
    latest, count = out["bob"]["pull_request"]
    assert latest.isoformat().startswith("2025-06-01") and count == 2
    assert None not in out  # deleted ("ghost") authors are ignored
