"""Admission controller for capability loading control."""
from __future__ import annotations

import hashlib
from typing import Set

from .engine import PolicyEngine
from .models import AdmissionDecision, DelegationPolicy


class AdmissionController:
    """Controls which capabilities can be loaded."""

    def __init__(self, policy_engine: PolicyEngine, trust_store: Set[str] | None = None):
        self.policy_engine = policy_engine
        self.trust_store: Set[str] = trust_store or set()

    def admit(self, spec_dict: dict, environment: str = "production") -> AdmissionDecision:
        """Admit or reject a capability for loading."""
        context = {"environment": environment}
        decision = self.policy_engine.evaluate(spec_dict, context)
        trust_level = self._determine_trust_level(spec_dict)
        canary = self._determine_canary(spec_dict, environment, trust_level)
        admitted = decision.allowed and self._trust_allows_loading(trust_level, environment)
        return AdmissionDecision(
            admitted=admitted,
            trust_level=trust_level,
            denials=decision.denials,
            warnings=decision.warnings,
            canary=canary,
        )

    def _determine_trust_level(self, spec_dict: dict) -> str:
        sig = spec_dict.get("signature", {})
        digest = sig.get("digest") if sig else None
        cert = sig.get("certificate") if sig else None
        author = spec_dict.get("metadata", {}).get("author", "")
        if digest and author in self.trust_store:
            return "audited"
        if digest and cert:
            return "verified"
        if digest:
            return "signed"
        return "unsigned"

    def _determine_canary(self, spec_dict: dict, environment: str, trust_level: str) -> bool:
        canary_cfg = spec_dict.get("lifecycle", {}).get("canary", {})
        if not canary_cfg.get("enabled", False):
            return False
        if environment != "production":
            return False
        if trust_level not in ("verified", "audited"):
            return False
        return True

    def _trust_allows_loading(self, trust_level: str, environment: str) -> bool:
        if environment == "production":
            return trust_level in ("verified", "audited")
        if environment == "staging":
            return trust_level in ("signed", "verified", "audited")
        return True

    def canary_filter(self, session_id: str, rollout_percent: float) -> bool:
        """Determine if a session falls into the canary group via consistent hashing."""
        if rollout_percent <= 0:
            return False
        if rollout_percent >= 100:
            return True
        hash_val = int(hashlib.sha256(session_id.encode()).hexdigest(), 16)
        bucket = (hash_val % 10000) / 100.0
        return bucket < rollout_percent
