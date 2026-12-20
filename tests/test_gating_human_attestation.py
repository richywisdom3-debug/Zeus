"""gating.review.decide: denied by default, granted only with a live
local-human attestation (OpenComputer approval button), never from
caller-supplied arguments.
"""
from __future__ import annotations

from zeus_integration.policy import IntegrationPolicy

CONFIG = {
    "policy": {
        "mode": "policy",
        "operator_identity": "opencomputer-operator",
        "observer_identity": "opencomputer-observer",
        "denied_boundary_capabilities": ["gating.review", "secrets.reveal"],
        "allowed_boundary_capabilities": ["gating.pending", "gating.history"],
        "auto_approve_requires_human": True,
    }
}


def _policy():
    return IntegrationPolicy(CONFIG)


def _decide(policy, **kwargs):
    return policy.authorize_boundary(
        "gating.review", {"approval_id": "x", "decision": "approve"},
        {"actor": "opencomputer-operator", "role": "operator", "method": "decide"},
        actor="opencomputer-operator", role="operator", method="decide", **kwargs)


def test_gating_review_denied_without_attestation():
    assert _decide(_policy()) is False


def test_gating_review_granted_with_live_human_attestation():
    policy = _policy()
    token = policy.human_attested.set(True)
    try:
        assert _decide(policy) is True
    finally:
        policy.human_attested.reset(token)
    # Attestation does not leak past the call.
    assert _decide(policy) is False


def test_gating_review_attestation_still_requires_operator_identity():
    policy = _policy()
    token = policy.human_attested.set(True)
    try:
        assert policy.authorize_boundary(
            "gating.review", {}, {}, actor="mallory", role="operator",
            method="decide") is False
        assert policy.authorize_boundary(
            "gating.review", {}, {}, actor="opencomputer-operator",
            role="observer", method="decide") is False
    finally:
        policy.human_attested.reset(token)
