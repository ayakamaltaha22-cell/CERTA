from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from .crypto import sha256_file
from .failures import FailureState
from .models import DSOInputs, SSC, VerificationResult
from .verifier import CERTADSOVerifier

ReplayFn = Callable[[DSOInputs, str], None]


@dataclass
class ReplayOutput:
    output_model_path: str
    result: VerificationResult


class ReplayExecutor:
    def __init__(self, verifier: CERTADSOVerifier) -> None:
        self.verifier = verifier

    def replay(self, ssc: SSC, inputs: DSOInputs, replay_fn: ReplayFn, output_model_path: str) -> ReplayOutput:
        Path(output_model_path).parent.mkdir(parents=True, exist_ok=True)
        replay_fn(inputs, output_model_path)
        expected = ssc.integrity_commitments.get("final_model_hash")
        actual = sha256_file(output_model_path)
        mode = ssc.replay_policy.get("mode", "exact")
        if mode == "exact" and actual != expected:
            return ReplayOutput(output_model_path, VerificationResult(False, "replay rejected", FailureState.REPLAY_FAILURE.value, {"expected": expected, "actual": actual}))
        # For tensor-valued tolerance replay, integrate a model-distance callback here.
        return ReplayOutput(output_model_path, VerificationResult(True, "replay accepted", FailureState.OK.value, {"mode": mode}))
