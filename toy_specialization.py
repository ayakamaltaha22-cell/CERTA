from __future__ import annotations
import json
from pathlib import Path
from certadso import CERTADSOEngine, CERTADSOVerifier, DSOInputs, KeyPair

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out"
KEYS = ROOT / "keys"


def toy_specialize(inputs: DSOInputs, output_model_path: str) -> None:
    """A deterministic toy specialization backend.

    Replace this function with LoRA, QLoRA, adapters, prompt tuning, or full fine-tuning.
    CERTA-DSO only requires that the backend writes the specialized model artifact.
    """
    base = json.loads(Path(inputs.base_model_path).read_text())
    data_text = "".join(Path(p).read_text() for p in inputs.dataset_paths)
    delta = len(data_text) + int(inputs.randomness.get("seed", 0))
    trainable = inputs.isolation.get("trainable_patterns", ["adapter_delta"])
    base["certadso_specialization"] = {
        "backend": inputs.isolation.get("backend", "toy"),
        "trainable": trainable,
        "delta": delta,
        "optimizer": inputs.optimizer,
        "curriculum": inputs.curriculum,
    }
    Path(output_model_path).write_text(json.dumps(base, sort_keys=True, indent=2))


def main() -> None:
    OUT.mkdir(exist_ok=True)
    KEYS.mkdir(exist_ok=True)
    base_path = OUT / "base_model.json"
    data_path = OUT / "train.jsonl"
    base_path.write_text(json.dumps({"model": "toy-llm", "parameters": {"w": [1, 2, 3]}}))
    data_path.write_text('{"prompt":"What is CERTA-DSO?","answer":"A certified specialization framework."}\n')

    keys = KeyPair.generate()
    keys.save(KEYS)
    inputs = DSOInputs(
        base_model_path=str(base_path),
        dataset_paths=[str(data_path)],
        curriculum={"epochs": 1, "order": "fixed", "stopping": "one_pass"},
        optimizer={"type": "AdamW", "lr": 0.0002, "projection": "certified_isolation_mask"},
        isolation={"backend": "lora", "trainable_patterns": ["lora_A", "lora_B"], "rank": 8, "alpha": 16},
        replay_policy={"mode": "exact", "tolerance": 0.0},
        randomness={"seed": 42, "prng": "python"},
    )
    engine = CERTADSOEngine(issuer="CERTA-DSO-v1", keypair=keys)
    result = engine.run(inputs, toy_specialize, str(OUT / "specialized_model.json"))
    result.ssc.save(OUT / "ssc.json")

    verifier = CERTADSOVerifier(keys.public_key_pem)
    vr = verifier.verify(result.ssc, result.specialized_model_path, base_model_path=str(base_path), dataset_paths=[str(data_path)])
    print(json.dumps(vr.__dict__, indent=2))
    print(f"SSC written to {OUT / 'ssc.json'}")


if __name__ == "__main__":
    main()
