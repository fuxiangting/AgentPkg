"""Cryptographic signing and verification for capability bundles."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


@dataclass
class SigningKey:
    """Signing key for bundle signatures."""
    key_bytes: bytes
    algorithm: str = "ed25519"

    def sign(self, data: bytes) -> bytes:
        """Sign data with this key."""
        if not HAS_CRYPTO:
            return self._dev_mode_sign(data)
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(self.key_bytes)
        return private_key.sign(data)

    def _dev_mode_sign(self, data: bytes) -> bytes:
        return hashlib.sHA256(self.key_bytes + data).digest()

    @classmethod
    def from_pem(cls, pem_data: bytes, password: bytes | None = None) -> SigningKey:
        """Load signing key from PEM format."""
        if not HAS_CRYPTO:
            raise ImportError("cryptography library required for PEM key loading")
        private_key = serialization.load_pem_private_key(pem_data, password=password, backend=default_backend())
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise ValueError("Key must be ed25519")
        return cls(key_bytes=private_key.private_bytes_raw(), algorithm="ed25519")

    def to_pem(self, password: bytes | None = None) -> bytes:
        """Export signing key to PEM format."""
        if not HAS_CRYPTO:
            raise ImportError("cryptography library required for PEM key export")
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(self.key_bytes)
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
        )


@dataclass
class VerificationKey:
    """Verification key for bundle signature verification."""
    key_bytes: bytes
    algorithm: str = "ed25519"

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Verify signature on data."""
        if not HAS_CRYPTO:
            expected = self._dev_mode_sign(data)
            return expected == signature
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(self.key_bytes)
        try:
            public_key.verify(signature, data)
            return True
        except Exception:
            return False

    @classmethod
    def from_signing_key(cls, signing_key: SigningKey) -> VerificationKey:
        """Derive verification key from signing key."""
        if not HAS_CRYPTO:
            return cls(key_bytes=hashlib.SHA256(signing_key.key_bytes).digest(), algorithm=signing_key.algorithm)
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(signing_key.key_bytes)
        public_key = private_key.public_key()
        return cls(key_bytes=public_key.public_bytes_raw(), algorithm=signing_key.algorithm)

    def to_pem(self) -> bytes:
        """Export verification key to PEM format."""
        if not HAS_CRYPTO:
            raise ImportError("cryptography library required for PEM key export")
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(self.key_bytes)
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )


class Signer:
    """Signs and verifies capability bundles."""

    def sign_bundle(self, bundle: Bundle, key: SigningKey) -> Bundle:
        """Sign a bundle and write signatures to the signatures directory."""
        from .bundle import Bundle, BundleManifest

        spec_yaml = yaml.dump(bundle.spec.model_dump(by_alias=True, mode="json"), default_flow_style=False, sort_keys=False)
        spec_bytes = spec_yaml.encode("utf-8")
        spec_signature = key.sign(spec_signature_input(spec_bytes))

        manifest_json = json.dumps({
            "files": [{"path": f.path, "hash": f.hash, "size": f.size} for f in bundle.manifest.files],
            "spec_hash": bundle.manifest.spec_hash
        }, sort_keys=True)
        manifest_bytes = manifest_json.encode("utf-8")
        manifest_signature = key.sign(spec_signature_input(manifest_bytes))

        bundle_dir = bundle.bundle_path.parent if bundle.bundle_path else Path.cwd() / ".apkg_temp"
        sigs_dir = bundle_dir / "signatures"
        sigs_dir.mkdir(parents=True, exist_ok=True)

        (sigs_dir / "spec.sig").write_bytes(spec_signature)
        (sigs_dir / "contents.manifest.sig").write_bytes(manifest_signature)

        return bundle

    def verify_bundle(self, bundle: Bundle, key: VerificationKey) -> bool:
        """Verify signatures on a bundle."""
        bundle_dir = bundle.bundle_path.parent if bundle.bundle_path else Path.cwd() / ".apkg_temp"
        sigs_dir = bundle_dir / "signatures"

        spec_sig_file = sigs_dir / "spec.sig"
        manifest_sig_file = sigs_dir / "contents.manifest.sig"

        if not spec_sig_file.exists() or not manifest_sig_file.exists():
            return False

        spec_yaml = yaml.dump(bundle.spec.model_dump(by_alias=True, mode="json"), default_flow_style=False, sort_keys=False)
        spec_bytes = spec_yaml.encode("utf-8")
        spec_signature = spec_sig_file.read_bytes()

        if not key.verify(spec_signature_input(spec_bytes), spec_signature):
            return False

        manifest_json = json.dumps({
            "files": [{"path": f.path, "hash": f.hash, "size": f.size} for f in bundle.manifest.files],
            "spec_hash": bundle.manifest.spec_hash
        }, sort_keys=True)
        manifest_bytes = manifest_json.encode("utf-8")
        manifest_signature = manifest_sig_file.read_bytes()

        return key.verify(spec_signature_input(manifest_bytes), manifest_signature)

    def generate_keypair(self) -> tuple[SigningKey, VerificationKey]:
        """Generate a new ed25519 keypair for signing."""
        if not HAS_CRYPTO:
            import os
            key_bytes = os.urandom(32)
        else:
            private_key = ed25519.Ed25519PrivateKey.generate()
            key_bytes = private_key.private_bytes_raw()

        signing_key = SigningKey(key_bytes=key_bytes, algorithm="ed25519")
        verification_key = VerificationKey.from_signing_key(signing_key)
        return signing_key, verification_key


def spec_signature_input(data: bytes) -> bytes:
    """Create signature input by prepending bundle magic bytes."""
    MAGIC = b"AGENTPKG_BUNDLE_V1\n"
    return MAGIC + hashlib.sha256(data).digest()
