"""Unit tests for Microsoft Intune Win32 Packager (deploy/intune/package_intunewin.py)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from deploy.intune.package_intunewin import create_intunewin_package


def _unpad_pkcs7(data: bytes, block_size: int = 16) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS7 padding length")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS7 padding bytes")
    return data[:-pad_len]


def test_package_intunewin_creation_and_cryptographic_verification(tmp_path: Path):
    """Verifies that create_intunewin_package produces a valid, decryptable .intunewin file."""
    # 1. Setup mock source directory with files
    src_dir = tmp_path / "source"
    src_dir.mkdir()
    
    install_script = src_dir / "install.ps1"
    install_script.write_text("Write-Output 'Installing ShadowAudit Agent'", encoding="utf-8")
    
    detection_script = src_dir / "detection.ps1"
    detection_script.write_text("Write-Output 'Checking installation'", encoding="utf-8")
    
    binary_payload = src_dir / "shadow-audit.exe"
    binary_payload.write_bytes(b"\x4D\x5A\x90\x00" + b"TEST_BINARY_PAYLOAD_SHADOW_AUDIT" * 50)

    out_file = tmp_path / "output" / "test_package.intunewin"

    # 2. Package into .intunewin
    created_path = create_intunewin_package(
        source_dir=src_dir,
        setup_file="install.ps1",
        output_path=out_file,
        app_name="ShadowAuditTest",
    )

    assert created_path.exists()
    assert created_path == out_file

    # 3. Verify outer zip structure matches official Microsoft IntuneWinPackage layout
    with zipfile.ZipFile(out_file, "r") as outer_zf:
        namelist = outer_zf.namelist()
        assert "IntuneWinPackage/Metadata/Detection.xml" in namelist
        assert "IntuneWinPackage/Contents/IntunePackage.intunewin" in namelist

        manifest_xml_bytes = outer_zf.read("IntuneWinPackage/Metadata/Detection.xml")
        encrypted_blob = outer_zf.read("IntuneWinPackage/Contents/IntunePackage.intunewin")

    # Official format: HMAC (32 bytes) + IV (16 bytes) + AES-256-CBC ciphertext
    assert len(encrypted_blob) > 48
    blob_mac = encrypted_blob[:32]
    blob_iv = encrypted_blob[32:48]
    ciphertext = encrypted_blob[48:]

    # 4. Parse Detection.xml
    root = ET.fromstring(manifest_xml_bytes)
    assert root.tag == "ApplicationInfo"
    assert root.find("Name").text == "ShadowAuditTest"
    assert root.find("FileName").text == "IntunePackage.intunewin"
    assert root.find("SetupFile").text == "install.ps1"

    enc_info = root.find("EncryptionInfo")
    assert enc_info is not None

    aes_key = base64.b64decode(enc_info.find("EncryptionKey").text)
    mac_key = base64.b64decode(enc_info.find("MacKey").text)
    iv = base64.b64decode(enc_info.find("InitializationVector").text)
    mac = base64.b64decode(enc_info.find("Mac").text)
    file_digest = base64.b64decode(enc_info.find("FileDigest").text)
    digest_alg = enc_info.find("FileDigestAlgorithm").text

    assert len(aes_key) == 32
    assert len(mac_key) == 32
    assert len(iv) == 16
    assert iv == blob_iv
    assert mac == blob_mac
    assert digest_alg == "SHA256"

    # 5. Cryptographic verification: HMAC over (IV + ciphertext)
    computed_mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    assert computed_mac == mac, "HMAC-SHA256 check failed on encrypted payload"

    # 6. Cryptographic verification: AES-256-CBC Decryption
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    decrypted_zip_bytes = _unpad_pkcs7(padded_plaintext)
    assert int(root.find("UnencryptedContentSize").text) == len(decrypted_zip_bytes)

    # 7. Integrity verification: SHA-256 hash
    assert hashlib.sha256(decrypted_zip_bytes).digest() == file_digest

    # 8. Unpack and verify inner zip content
    with zipfile.ZipFile(io.BytesIO(decrypted_zip_bytes), "r") as inner_zf:
        inner_names = inner_zf.namelist()
        assert "install.ps1" in inner_names
        assert "detection.ps1" in inner_names
        assert "shadow-audit.exe" in inner_names

        assert inner_zf.read("install.ps1") == install_script.read_bytes()
        assert inner_zf.read("detection.ps1") == detection_script.read_bytes()
        assert inner_zf.read("shadow-audit.exe") == binary_payload.read_bytes()
