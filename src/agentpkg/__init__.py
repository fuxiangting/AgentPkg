"""AgentPkg - npm + Docker Registry for Agent Capabilities.

A framework-agnostic governance layer for Agent capabilities:
package, sign, publish, install, enforce, audit, and govern.

Modules:
    spec      — Capability specification models, validation, and migration
    builder   — Package building, bundling, and cryptographic signing
    registry  — Content-addressable capability storage (SQLite-backed)
    enforcer  — Runtime capability boundary enforcement
    audit     — Structured event logging and query bus
    policy    — Policy engine and admission control
    adapters  — MCP and A2A integration adapters
    cli       — Command-line interface (Click + Rich)
    sdk       — Python SDK for programmatic access
"""
from __future__ import annotations

__version__ = "0.1.0"
__author__ = "Xiangting Fu"
