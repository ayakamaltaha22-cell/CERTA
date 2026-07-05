from __future__ import annotations
import json
import platform
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from .canonical import canonical_bytes, canonical_json
from .crypto import sha256_bytes


@dataclass
class DSOInputs:
    base_model_path: str
    dataset_paths: List[str]
    curriculum: Dict[str, Any]
    optimizer: Dict[str, Any]
    isolation: Dict[str, Any]
    replay_policy: Dict[str, Any]
    randomness: Dict[str, Any]
    tokenizer_path: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VerificationResult:
    valid: bool
    status: str
    failure_state: str = "OK"
    diagnostics: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SSC:
    certificate_id: str
    version: str
    issuer: str
    created_utc: str
    status: str
    base_model_commitment: Dict[str, Any]
    dataset_commitment: Dict[str, Any]
    curriculum_commitment: Dict[str, Any]
    optimizer_contract: Dict[str, Any]
    isolation_specification: Dict[str, Any]
    randomness_controls: Dict[str, Any]
    execution_environment: Dict[str, Any]
    replay_policy: Dict[str, Any]
    integrity_commitments: Dict[str, Any]
    digital_signature: Dict[str, Any]
    verification_interfaces: Dict[str, Any] = field(default_factory=dict)

    def unsigned_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["digital_signature"] = {
            "algorithm": self.digital_signature.get("algorithm", "Ed25519"),
            "public_key_id": self.digital_signature.get("public_key_id", ""),
            "signature": "",
        }
        return d

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def canonical_unsigned_bytes(self) -> bytes:
        return canonical_bytes(self.unsigned_dict())

    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True), encoding="utf-8")

    @staticmethod
    def load(path: str | Path) -> "SSC":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return SSC(**data)


def environment_fingerprint(extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    env = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
    }
    if extra:
        env.update(extra)
    env["environment_hash"] = sha256_bytes(canonical_json(env).encode("utf-8"))
    return env


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
