from __future__ import annotations
import argparse
import json
from pathlib import Path
from .crypto import KeyPair
from .models import SSC
from .verifier import CERTADSOVerifier


def main() -> None:
    parser = argparse.ArgumentParser(prog="certadso", description="CERTA-DSO certification CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_key = sub.add_parser("keygen", help="Generate Ed25519 signing keys")
    p_key.add_argument("--out", required=True)

    p_verify = sub.add_parser("verify", help="Verify SSC and specialized model artifact")
    p_verify.add_argument("--ssc", required=True)
    p_verify.add_argument("--artifact", required=True)
    p_verify.add_argument("--public-key", required=True)
    p_verify.add_argument("--base-model")
    p_verify.add_argument("--dataset", action="append", default=[])
    p_verify.add_argument("--strict-environment", action="store_true")

    args = parser.parse_args()
    if args.cmd == "keygen":
        KeyPair.generate().save(args.out)
        print(f"Keys written to {args.out}")
        return

    if args.cmd == "verify":
        ssc = SSC.load(args.ssc)
        pub = Path(args.public_key).read_bytes()
        verifier = CERTADSOVerifier(pub, strict_environment=args.strict_environment)
        result = verifier.verify(ssc, args.artifact, base_model_path=args.base_model, dataset_paths=args.dataset or None)
        print(json.dumps(result.__dict__, indent=2))
        raise SystemExit(0 if result.valid else 1)


if __name__ == "__main__":
    main()
