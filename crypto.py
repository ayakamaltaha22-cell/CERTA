from __future__ import annotations
import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class KeyPair:
    private_key_pem: Optional[bytes]
    public_key_pem: bytes

    @staticmethod
    def generate() -> "KeyPair":
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except Exception as exc:  # pragma: no cover
            raise RuntimeError("Install cryptography for Ed25519 signing: pip install cryptography") from exc
        private_key = Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return KeyPair(private_pem, public_pem)

    def save(self, out_dir: str | Path) -> None:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        if self.private_key_pem:
            (out / "ed25519_private.pem").write_bytes(self.private_key_pem)
        (out / "ed25519_public.pem").write_bytes(self.public_key_pem)

    @staticmethod
    def load(private_key_path: str | Path | None = None, public_key_path: str | Path | None = None) -> "KeyPair":
        private_pem = Path(private_key_path).read_bytes() if private_key_path else None
        public_pem = Path(public_key_path).read_bytes() if public_key_path else b""
        if private_pem and not public_pem:
            from cryptography.hazmat.primitives import serialization
            private_key = serialization.load_pem_private_key(private_pem, password=None)
            public_pem = private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        return KeyPair(private_pem, public_pem)


def sign_ed25519(private_key_pem: bytes, payload: bytes) -> str:
    from cryptography.hazmat.primitives import serialization
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    return b64e(private_key.sign(payload))


def verify_ed25519(public_key_pem: bytes, payload: bytes, signature_b64: str) -> bool:
    from cryptography.hazmat.primitives import serialization
    public_key = serialization.load_pem_public_key(public_key_pem)
    try:
        public_key.verify(b64d(signature_b64), payload)
        return True
    except Exception:
        return False
