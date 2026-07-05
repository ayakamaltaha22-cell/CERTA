# CERTA-DSO

Reference implementation of **CERTA-DSO: Certified Bi-Output Transformation Framework for Domain-Specialized LLMs**.

CERTA-DSO treats domain specialization as a bi-output transformation:

```text
DSO_CERTA(M0, D, C, O, I, E, R) -> (M*, C_SSC)
```

where the output is both a specialized model artifact and a machine-verifiable Specialization Support Certificate (SSC). The SSC binds the base model, dataset commitment, curriculum, optimizer contract, parameter isolation mask, randomness controls, execution environment, transformation hash tree, and digital signature.

This repository contains a lightweight, backend-agnostic Python implementation. It can certify LoRA, adapter, prompt/prefix tuning, partial fine-tuning, or any custom training backend through the same certification layer.

## Features

- Canonical JSON serialization
- SHA-256 artifact commitments
- Dataset Merkle-root construction
- Base-model commitment
- Curriculum and optimizer commitments
- Certificate-defined isolation mask
- Transformation hash tree
- Ed25519 digital signatures
- Machine-verifiable SSC validation
- Deterministic/tolerance-bounded replay hooks
- Explicit CERTA-DSO failure states
- CLI for creating keys, generating SSCs, verifying SSCs, and replaying runs

## Install

```bash
pip install -e .
```

Optional signing dependency:

```bash
pip install cryptography
```

## Quick start

```bash
python -m certadso.cli keygen --out keys
python examples/toy_specialization.py
python -m certadso.cli verify --ssc out/ssc.json --artifact out/specialized_model.json --public-key keys/ed25519_public.pem
```

## Minimal API example

```python
from certadso import CERTADSOEngine, DSOInputs, KeyPair

keys = KeyPair.generate()
engine = CERTADSOEngine(issuer="CERTA-DSO-v1", keypair=keys)

result = engine.run(
    inputs=DSOInputs(
        base_model_path="base_model.json",
        dataset_paths=["data/train.jsonl"],
        curriculum={"epochs": 1, "order": "fixed"},
        optimizer={"type": "AdamW", "lr": 2e-4},
        isolation={"backend": "lora", "trainable_patterns": ["lora_A", "lora_B"]},
        replay_policy={"mode": "exact", "tolerance": 0.0},
        randomness={"seed": 42},
    ),
    specialize_fn=my_training_backend,
    output_model_path="out/specialized_model.bin",
)

result.ssc.save("out/ssc.json")
```

`specialize_fn` is user-provided. It receives `inputs` and `output_model_path`, performs specialization with any backend, and writes the specialized model artifact.

## Repository structure

```text
certadso/
  __init__.py
  canonical.py
  crypto.py
  merkle.py
  models.py
  engine.py
  verifier.py
  replay.py
  failures.py
  cli.py
examples/
  toy_specialization.py
tests/
  test_core.py
```

## Scope

This code certifies transformation integrity, provenance, replay configuration, parameter-isolation commitments, and model-certificate consistency. It does not prove that training was executed correctly in zero knowledge, guarantee dataset quality, or guarantee bit-identical replay across arbitrary hardware.
