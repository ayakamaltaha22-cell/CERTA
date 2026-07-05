from __future__ import annotations
from pathlib import Path
from typing import Optional, Dict, Any
from .canonical import canonical_bytes
from .crypto import sha256_bytes, sha256_file, verify_ed25519
from .failures import FailureState
from .merkle import build_merkle_tree
from .models import SSC, VerificationResult, environment_fingerprint


class CERTADSOVerifier:
    def __init__(self, public_key_pem: bytes, strict_environment: bool = False) -> None:
        self.public_key_pem = public_key_pem
        self.strict_environment = strict_environment

    def verify(self, ssc: SSC, specialized_model_path: str, base_model_path: Optional[str] = None,
               dataset_paths: Optional[list[str]] = None) -> VerificationResult:
        try:
            self._verify_signature(ssc)
            self._verify_integrity_tree(ssc)
            self._verify_model_commitment(ssc, specialized_model_path)
            if base_model_path:
                self._verify_base_model(ssc, base_model_path)
            if dataset_paths:
                self._verify_dataset(ssc, dataset_paths)
            if self.strict_environment:
                self._verify_environment(ssc)
            return VerificationResult(True, "accepted", FailureState.OK.value, {})
        except VerificationError as exc:
            return VerificationResult(False, "rejected", exc.failure_state.value, exc.diagnostics)

    def _verify_signature(self, ssc: SSC) -> None:
        sig = ssc.digital_signature.get("signature", "")
        if not sig or not verify_ed25519(self.public_key_pem, ssc.canonical_unsigned_bytes(), sig):
            raise VerificationError(FailureState.SSC_INTEGRITY_FAILURE, {"reason": "signature invalid"})

    def _verify_integrity_tree(self, ssc: SSC) -> None:
        component_hashes = dict(ssc.integrity_commitments.get("component_hashes", {}))
        expected = {
            "base_model_commitment": sha256_bytes(canonical_bytes(ssc.base_model_commitment)),
            "dataset_commitment": sha256_bytes(canonical_bytes(ssc.dataset_commitment)),
            "curriculum_commitment": sha256_bytes(canonical_bytes(ssc.curriculum_commitment)),
            "optimizer_contract": sha256_bytes(canonical_bytes(ssc.optimizer_contract)),
            "isolation_specification": sha256_bytes(canonical_bytes(ssc.isolation_specification)),
            "randomness_controls": sha256_bytes(canonical_bytes(ssc.randomness_controls)),
            "execution_environment": sha256_bytes(canonical_bytes(ssc.execution_environment)),
            "replay_policy": sha256_bytes(canonical_bytes(ssc.replay_policy)),
            "final_model_commitment": ssc.integrity_commitments.get("final_model_hash", ""),
        }
        if component_hashes != expected:
            raise VerificationError(FailureState.SSC_INTEGRITY_FAILURE, {"reason": "component hash mismatch"})
        root = build_merkle_tree(component_hashes.values()).root
        if root != ssc.integrity_commitments.get("transformation_root_hash"):
            raise VerificationError(FailureState.SSC_INTEGRITY_FAILURE, {"reason": "root hash mismatch"})

    def _verify_model_commitment(self, ssc: SSC, specialized_model_path: str) -> None:
        actual = sha256_file(specialized_model_path)
        expected = ssc.integrity_commitments.get("final_model_hash")
        if actual != expected:
            raise VerificationError(FailureState.MODEL_COMMITMENT_MISMATCH, {"expected": expected, "actual": actual})

    def _verify_base_model(self, ssc: SSC, base_model_path: str) -> None:
        actual = sha256_file(base_model_path)
        expected = ssc.base_model_commitment.get("base_model_hash")
        if actual != expected:
            raise VerificationError(FailureState.BASE_MODEL_MISMATCH, {"expected": expected, "actual": actual})

    def _verify_dataset(self, ssc: SSC, dataset_paths: list[str]) -> None:
        hashes = {str(p): sha256_file(p) for p in dataset_paths}
        root = build_merkle_tree(hashes.values()).root
        expected = ssc.dataset_commitment.get("dataset_hash_root")
        if root != expected:
            raise VerificationError(FailureState.DATASET_HASH_MISMATCH, {"expected": expected, "actual": root})

    def _verify_environment(self, ssc: SSC) -> None:
        current = environment_fingerprint()
        if current.get("environment_hash") != ssc.execution_environment.get("environment_hash"):
            raise VerificationError(FailureState.ENVIRONMENT_MISMATCH, {"expected": ssc.execution_environment, "actual": current})


class VerificationError(Exception):
    def __init__(self, failure_state: FailureState, diagnostics: Dict[str, Any]):
        super().__init__(failure_state.value)
        self.failure_state = failure_state
        self.diagnostics = diagnostics
