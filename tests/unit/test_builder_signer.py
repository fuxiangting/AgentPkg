"""Unit tests for Signer and related cryptographic classes."""
from __future__ import annotations

from pathlib import Path

import pytest

from agentpkg.builder.signer import (
    Signer,
    SigningKey,
    VerificationKey,
    spec_signature_input,
)
from agentpkg.builder.pack import CapabilityBuilder
from agentpkg.builder.bundle import Bundle


class TestSigningKey:
    """Tests for SigningKey."""

    def test_generate_signing_key(self) -> None:
        """Test generating a new signing key."""
        key = SigningKey(key_bytes=b"test-key-bytes-32-long!!!!!")
        assert key.algorithm == "ed25519"
        assert len(key.key_bytes) > 0

    def test_sign_data(self) -> None:
        """Test signing data with a key."""
        key = SigningKey(key_bytes=b"a" * 32)
        data = b"test data to sign"
        signature = key.sign(data)
        assert signature is not None
        assert len(signature) > 0

    def test_sign_consistency(self) -> None:
        """Test that signing same data produces same result (in dev mode or with same key)."""
        key = SigningKey(key_bytes=b"a" * 32)
        data = b"consistent data"
        sig1 = key.sign(data)
        sig2 = key.sign(data)
        # Note: In cryptography mode, signatures are deterministic
        # In dev mode, they may not be
        assert sig1 == sig2

    def test_sign_different_data_different_signature(self) -> None:
        """Test that signing different data produces different signatures."""
        key = SigningKey(key_bytes=b"b" * 32)
        sig1 = key.sign(b"data1")
        sig2 = key.sign(b"data2")
        assert sig1 != sig2


class TestVerificationKey:
    """Tests for VerificationKey."""

    def test_derive_from_signing_key(self) -> None:
        """Test deriving verification key from signing key."""
        signing_key = SigningKey(key_bytes=b"c" * 32)
        verification_key = VerificationKey.from_signing_key(signing_key)
        assert verification_key.algorithm == "ed25519"
        assert verification_key.key_bytes != signing_key.key_bytes

    def test_verify_valid_signature(self) -> None:
        """Test verifying a valid signature."""
        signing_key = SigningKey(key_bytes=b"d" * 32)
        verification_key = VerificationKey.from_signing_key(signing_key)
        data = b"data to verify"
        signature = signing_key.sign(data)
        assert verification_key.verify(data, signature) is True

    def test_verify_invalid_signature(self) -> None:
        """Test verifying an invalid signature."""
        signing_key = SigningKey(key_bytes=b"e" * 32)
        verification_key = VerificationKey.from_signing_key(signing_key)
        data = b"original data"
        wrong_signature = b"wrong signature"
        assert verification_key.verify(data, wrong_signature) is False

    def test_verify_tampered_data(self) -> None:
        """Test verifying signature on tampered data."""
        signing_key = SigningKey(key_bytes=b"f" * 32)
        verification_key = VerificationKey.from_signing_key(signing_key)
        original_data = b"original data"
        signature = signing_key.sign(original_data)
        tampered_data = b"tampered data"
        assert verification_key.verify(tampered_data, signature) is False


class TestSignerGenerateKeypair:
    """Tests for Signer.generate_keypair()."""

    def test_generate_keypair(self) -> None:
        """Test generating a keypair."""
        signer = Signer()
        signing_key, verification_key = signer.generate_keypair()
        assert isinstance(signing_key, SigningKey)
        assert isinstance(verification_key, VerificationKey)
        assert signing_key.algorithm == "ed25519"
        assert verification_key.algorithm == "ed25519"

    def test_generated_keys_work_together(self) -> None:
        """Test that generated keys can sign and verify."""
        signer = Signer()
        signing_key, verification_key = signer.generate_keypair()
        data = b"test data"
        signature = signing_key.sign(data)
        assert verification_key.verify(data, signature) is True

    def test_multiple_keypairs_are_different(self) -> None:
        """Test that multiple keypairs are different."""
        signer = Signer()
        sk1, vk1 = signer.generate_keypair()
        sk2, vk2 = signer.generate_keypair()
        assert sk1.key_bytes != sk2.key_bytes
        assert vk1.key_bytes != vk2.key_bytes


class TestSpecSignatureInput:
    """Tests for spec_signature_input function."""

    def test_spec_signature_input_format(self) -> None:
        """Test the format of spec signature input."""
        data = b"test spec data"
        result = spec_signature_input(data)
        assert result.startswith(b"AGENTPKG_BUNDLE_V1\n")
        assert len(result) > len(data)

    def test_spec_signature_input_deterministic(self) -> None:
        """Test that spec signature input is deterministic."""
        data = b"deterministic data"
        result1 = spec_signature_input(data)
        result2 = spec_signature_input(data)
        assert result1 == result2


class TestSignerSignBundle:
    """Tests for Signer.sign_bundle()."""

    def test_sign_bundle(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test signing a bundle."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        bundle.bundle_path = tmp_path / "signed-bundle" / "bundle.json"
        bundle.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        # Write a dummy file to make the path valid
        bundle.bundle_path.write_text("{}")

        signer = Signer()
        signing_key, _ = signer.generate_keypair()
        result = signer.sign_bundle(bundle, signing_key)
        assert result is bundle
        assert (bundle.bundle_path.parent / "signatures" / "spec.sig").exists()
        assert (bundle.bundle_path.parent / "signatures" / "contents.manifest.sig").exists()


class TestSignerVerifyBundle:
    """Tests for Signer.verify_bundle()."""

    def test_verify_signed_bundle(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test verifying a signed bundle."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        bundle.bundle_path = tmp_path / "verify-bundle" / "bundle.json"
        bundle.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle.bundle_path.write_text("{}")

        signer = Signer()
        signing_key, verification_key = signer.generate_keypair()
        signer.sign_bundle(bundle, signing_key)
        assert signer.verify_bundle(bundle, verification_key) is True

    def test_verify_unsigned_bundle(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test verifying an unsigned bundle fails."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        bundle.bundle_path = tmp_path / "unsigned-bundle" / "bundle.json"
        bundle.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle.bundle_path.write_text("{}")

        _, verification_key = Signer().generate_keypair()
        assert Signer().verify_bundle(bundle, verification_key) is False

    def test_verify_tampered_bundle(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test verifying a tampered bundle fails."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        bundle.bundle_path = tmp_path / "tampered-bundle" / "bundle.json"
        bundle.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle.bundle_path.write_text("{}")

        signer = Signer()
        signing_key, verification_key = signer.generate_keypair()
        signer.sign_bundle(bundle, signing_key)
        sig_file = bundle.bundle_path.parent / "signatures" / "spec.sig"
        sig_file.write_bytes(b"tampered")
        assert signer.verify_bundle(bundle, verification_key) is False

    def test_verify_with_wrong_key(self, tmp_path: Path, sample_capability_dir: Path) -> None:
        """Test verifying with wrong key fails."""
        builder = CapabilityBuilder()
        bundle = builder.build(sample_capability_dir)
        bundle.bundle_path = tmp_path / "wrong-key-bundle" / "bundle.json"
        bundle.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle.bundle_path.write_text("{}")

        signer = Signer()
        _, verification_key1 = signer.generate_keypair()
        signing_key2, verification_key2 = signer.generate_keypair()
        signer.sign_bundle(bundle, signing_key2)
        assert signer.verify_bundle(bundle, verification_key1) is False
        assert signer.verify_bundle(bundle, verification_key2) is True
