from __future__ import annotations
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Any
from .canonical import canonical_bytes, canonical_json
from .crypto import KeyPair, sha256_bytes, sha256_file, sign_ed25519
from .merkle import build_merkle_tree
from .models import DSOInputs, SSC, environment_fingerprint, utc_now

SpecializeFn = Callable[[DSOInputs, str], None]


@dataclass
class DSOResult:
    specialized_model_path: str
    ssc: SSC


class CERTADSOEngine:
    def __init__(self, issuer: str, keypair: KeyPair, version: str = "1.0.0") -> None:
        if not keypair.private_key_pem:
            raise ValueError("A private key is required to issue an SSC.")
        self.issuer = issuer
        self.keypair = keypair
        self.version = version

    def run(self, inputs: DSOInputs, specialize_fn: SpecializeFn, output_model_path: str) -> DSOResult:
        Path(output_model_path).parent.mkdir(parents=True, exist_ok=True)
        specialize_fn(inputs, output_model_path)
        ssc = self.assemble_ssc(inputs, output_model_path)
        return DSOResult(output_model_path, ssc)

    def assemble_ssc(self, inputs: DSOInputs, specialized_model_path: str) -> SSC:
        base_hash = sha256_file(inputs.base_model_path)
        tokenizer_hash = sha256_file(inputs.tokenizer_path) if inputs.tokenizer_path else None
        shard_hashes = {str(p): sha256_file(p) for p in inputs.dataset_paths}
        dataset_tree = build_merkle_tree(shard_hashes.values())

        base_model_commitment = {
            "path": inputs.base_model_path,
            "base_model_hash": base_hash,
            "tokenizer_hash": tokenizer_hash,
        }
        dataset_commitment = {
            "dataset_paths": inputs.dataset_paths,
            "shard_hashes": shard_hashes,
            "dataset_hash_root": dataset_tree.root,
        }
        curriculum_commitment = {
            "specification": inputs.curriculum,
            "curriculum_hash": sha256_bytes(canonical_bytes(inputs.curriculum)),
        }
        optimizer_contract = {
            "specification": inputs.optimizer,
            "optimizer_hash": sha256_bytes(canonical_bytes(inputs.optimizer)),
        }
        isolation_specification = {
            "specification": inputs.isolation,
            "mask_hash": sha256_bytes(canonical_bytes(inputs.isolation)),
        }
        randomness_controls = {
            "specification": inputs.randomness,
            "randomness_hash": sha256_bytes(canonical_bytes(inputs.randomness)),
        }
        execution_environment = environment_fingerprint(inputs.metadata.get("environment", {}))
        final_model_hash = sha256_file(specialized_model_path)

        component_hashes: Dict[str, str] = {
            "base_model_commitment": sha256_bytes(canonical_bytes(base_model_commitment)),
            "dataset_commitment": sha256_bytes(canonical_bytes(dataset_commitment)),
            "curriculum_commitment": sha256_bytes(canonical_bytes(curriculum_commitment)),
            "optimizer_contract": sha256_bytes(canonical_bytes(optimizer_contract)),
            "isolation_specification": sha256_bytes(canonical_bytes(isolation_specification)),
            "randomness_controls": sha256_bytes(canonical_bytes(randomness_controls)),
            "execution_environment": sha256_bytes(canonical_bytes(execution_environment)),
            "replay_policy": sha256_bytes(canonical_bytes(inputs.replay_policy)),
            "final_model_commitment": final_model_hash,
        }
        transformation_tree = build_merkle_tree(component_hashes.values())
        integrity_commitments = {
            "component_hashes": component_hashes,
            "transformation_root_hash": transformation_tree.root,
            "final_model_hash": final_model_hash,
        }
        key_id = sha256_bytes(self.keypair.public_key_pem)[:16]
        ssc = SSC(
            certificate_id=f"SSC-{uuid.uuid4()}",
            version=self.version,
            issuer=self.issuer,
            created_utc=utc_now(),
            status="VALID",
            base_model_commitment=base_model_commitment,
            dataset_commitment=dataset_commitment,
            curriculum_commitment=curriculum_commitment,
            optimizer_contract=optimizer_contract,
            isolation_specification=isolation_specification,
            randomness_controls=randomness_controls,
            execution_environment=execution_environment,
            replay_policy=inputs.replay_policy,
            integrity_commitments=integrity_commitments,
            digital_signature={"algorithm": "Ed25519", "public_key_id": key_id, "signature": ""},
            verification_interfaces={"verify": "certadso.verifier.CERTADSOVerifier", "replay": "certadso.replay.ReplayExecutor"},
        )
        ssc.digital_signature["signature"] = sign_ed25519(self.keypair.private_key_pem, ssc.canonical_unsigned_bytes())
        return ssc
