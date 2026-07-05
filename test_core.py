from pathlib import Path
from certadso import CERTADSOEngine, CERTADSOVerifier, DSOInputs, KeyPair


def specialize(inputs, output_model_path):
    Path(output_model_path).write_text(Path(inputs.base_model_path).read_text() + "\n# specialized")


def test_issue_and_verify(tmp_path):
    base = tmp_path / "base.txt"
    data = tmp_path / "data.txt"
    model = tmp_path / "model.txt"
    base.write_text("base")
    data.write_text("data")
    keys = KeyPair.generate()
    inputs = DSOInputs(
        base_model_path=str(base), dataset_paths=[str(data)], curriculum={"epochs": 1},
        optimizer={"type": "AdamW"}, isolation={"backend": "lora", "trainable_patterns": ["lora"]},
        replay_policy={"mode": "exact"}, randomness={"seed": 1},
    )
    result = CERTADSOEngine("test", keys).run(inputs, specialize, str(model))
    verified = CERTADSOVerifier(keys.public_key_pem).verify(result.ssc, str(model), str(base), [str(data)])
    assert verified.valid


def test_detect_model_tamper(tmp_path):
    base = tmp_path / "base.txt"
    data = tmp_path / "data.txt"
    model = tmp_path / "model.txt"
    base.write_text("base")
    data.write_text("data")
    keys = KeyPair.generate()
    inputs = DSOInputs(str(base), [str(data)], {"epochs": 1}, {"type": "AdamW"}, {"backend": "lora"}, {"mode": "exact"}, {"seed": 1})
    result = CERTADSOEngine("test", keys).run(inputs, specialize, str(model))
    model.write_text("tampered")
    verified = CERTADSOVerifier(keys.public_key_pem).verify(result.ssc, str(model))
    assert not verified.valid
    assert verified.failure_state == "MODEL_COMMITMENT_MISMATCH"
