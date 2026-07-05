from __future__ import annotations
from dataclasses import dataclass
from typing import Iterable, List
from .crypto import sha256_bytes


@dataclass(frozen=True)
class MerkleTree:
    leaves: List[str]
    levels: List[List[str]]

    @property
    def root(self) -> str:
        return self.levels[-1][0] if self.levels else sha256_bytes(b"")


def build_merkle_tree(leaf_hashes: Iterable[str]) -> MerkleTree:
    leaves = sorted(list(leaf_hashes))
    if not leaves:
        leaves = [sha256_bytes(b"")]
    levels = [leaves]
    current = leaves
    while len(current) > 1:
        nxt = []
        for i in range(0, len(current), 2):
            left = current[i]
            right = current[i + 1] if i + 1 < len(current) else left
            nxt.append(sha256_bytes((left + right).encode("ascii")))
        levels.append(nxt)
        current = nxt
    return MerkleTree(leaves=leaves, levels=levels)
