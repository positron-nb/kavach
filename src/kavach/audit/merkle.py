"""RFC 6962 (Certificate Transparency) Merkle tree hash over audit entry hashes, maintained incrementally.

The frontier holds the roots of the perfect subtrees that make up the log (one per set bit of the record count),
so appending is O(log n) and the root for any size is a right-to-left fold of the frontier. A signed root anchors
the whole history: truncating, reordering or rewriting any record changes it. It also enables O(log n) inclusion
proofs for a single record (Crosby and Wallach 2009; RFC 6962 section 2.1).
"""

from __future__ import annotations

import hashlib

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


def leaf_hash(entry_hash_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(entry_hash_hex)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleFrontier:
    def __init__(self) -> None:
        self.size = 0
        self._frontier: list[tuple[int, bytes]] = []  # (height, subtree root), largest subtree first

    def append(self, entry_hash_hex: str) -> None:
        height, node = 0, leaf_hash(entry_hash_hex)
        while self._frontier and self._frontier[-1][0] == height:
            _, left = self._frontier.pop()
            node = node_hash(left, node)
            height += 1
        self._frontier.append((height, node))
        self.size += 1

    def root(self) -> str:
        if not self._frontier:
            return EMPTY_ROOT
        acc = self._frontier[-1][1]
        for _, node in reversed(self._frontier[:-1]):
            acc = node_hash(node, acc)
        return acc.hex()


def root_of(entry_hashes: list[str]) -> str:
    frontier = MerkleFrontier()
    for h in entry_hashes:
        frontier.append(h)
    return frontier.root()


def inclusion_proof(entry_hashes: list[str], index: int) -> list[str]:
    """Audit path for leaf `index` (RFC 6962 PATH), as hex node hashes from the leaf upward."""

    def mth(lo: int, hi: int) -> bytes:
        if hi - lo == 1:
            return leaf_hash(entry_hashes[lo])
        k = 1
        while k * 2 < hi - lo:
            k *= 2
        return node_hash(mth(lo, lo + k), mth(lo + k, hi))

    def path(m: int, lo: int, hi: int) -> list[bytes]:
        if hi - lo == 1:
            return []
        k = 1
        while k * 2 < hi - lo:
            k *= 2
        if m < k:
            return path(m, lo, lo + k) + [mth(lo + k, hi)]
        return path(m - k, lo + k, hi) + [mth(lo, lo + k)]

    return [h.hex() for h in path(index, 0, len(entry_hashes))]


def verify_inclusion(entry_hash_hex: str, index: int, size: int, proof: list[str], root_hex: str) -> bool:
    """RFC 9162 section 2.1.3.2 verification of an inclusion proof."""
    if not 0 <= index < size:
        return False
    fn, sn = index, size - 1
    node = leaf_hash(entry_hash_hex)
    for sibling_hex in proof:
        sibling = bytes.fromhex(sibling_hex)
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            node = node_hash(sibling, node)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            node = node_hash(node, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and node.hex() == root_hex
