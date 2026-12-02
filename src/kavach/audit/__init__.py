"""Tamper-evident audit trail: signed hash-chained JSON Lines, a signed Merkle head, and an offline verifier."""

from kavach.audit.log import AuditLog, entry_hash, head_path

__all__ = ["AuditLog", "entry_hash", "head_path"]
