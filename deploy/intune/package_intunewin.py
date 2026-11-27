"""Microsoft Intune Win32 App Packager (.intunewin generator).

Packages an input directory and setup file into a Microsoft Intune .intunewin
encrypted archive without requiring Windows or IntuneWinAppUtil.exe.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import os
import secrets
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _pad_pkcs7(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def create_intunewin_package(
    source_dir: Path,
    setup_file: str,
    output_path: Path,
    app_name: str = "ShadowAudit",
) -> Path:
    """Creates a standard .intunewin encrypted bundle from an input directory."""
    if not source_dir.exists():
        raise FileNotFoundError(f"Source directory {source_dir} not found.")

    # 1. Create in-memory zip of unencrypted source directory contents
    unencrypted_zip_buffer = io.BytesIO()
    total_uncompressed_size = 0

    with zipfile.ZipFile(unencrypted_zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(source_dir):
            for file in files:
                file_path = Path(root) / file
                # Don't pack existing .intunewin or git files
                if file.endswith(".intunewin") or ".git" in str(file_path):
                    continue
                arcname = file_path.relative_to(source_dir)
                total_uncompressed_size += file_path.stat().st_size
                zf.write(file_path, arcname=arcname)

    unencrypted_data = unencrypted_zip_buffer.getvalue()
    unencrypted_hash = hashlib.sha256(unencrypted_data).digest()

    # 2. Cryptographic keys for Intune encryption (AES-256-CBC + HMAC-SHA256)
    aes_key = secrets.token_bytes(32)  # 256-bit AES
    mac_key = secrets.token_bytes(32)  # 256-bit HMAC
    iv = secrets.token_bytes(16)       # 128-bit IV

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    padded_data = _pad_pkcs7(unencrypted_data)
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Official Microsoft IntuneWinAppUtil format:
    # HMAC-SHA256 is computed over (IV + Ciphertext), and the encrypted content blob
    # stored at IntuneWinPackage/Contents/IntunePackage.intunewin is (HMAC + IV + Ciphertext).
    mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    encrypted_blob = mac + iv + ciphertext

    # 3. Build Microsoft Intune Detection.xml Metadata Manifest
    root_el = ET.Element("ApplicationInfo", {
        "xmlns:xsd": "http://www.w3.org/2001/XMLSchema",
        "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "ToolVersion": "1.8.4.0",
    })

    name_el = ET.SubElement(root_el, "Name")
    name_el.text = app_name

    unenc_el = ET.SubElement(root_el, "UnencryptedContentSize")
    unenc_el.text = str(len(unencrypted_data))

    file_name_el = ET.SubElement(root_el, "FileName")
    file_name_el.text = "IntunePackage.intunewin"

    setup_el = ET.SubElement(root_el, "SetupFile")
    setup_el.text = setup_file

    enc_el = ET.SubElement(root_el, "EncryptionInfo")

    enc_key_el = ET.SubElement(enc_el, "EncryptionKey")
    enc_key_el.text = base64.b64encode(aes_key).decode("ascii")

    mac_key_el = ET.SubElement(enc_el, "MacKey")
    mac_key_el.text = base64.b64encode(mac_key).decode("ascii")

    iv_el = ET.SubElement(enc_el, "InitializationVector")
    iv_el.text = base64.b64encode(iv).decode("ascii")

    mac_el = ET.SubElement(enc_el, "Mac")
    mac_el.text = base64.b64encode(mac).decode("ascii")

    prof_el = ET.SubElement(enc_el, "ProfileIdentifier")
    prof_el.text = "ProfileVersion1"

    digest_el = ET.SubElement(enc_el, "FileDigest")
    digest_el.text = base64.b64encode(unencrypted_hash).decode("ascii")

    alg_el = ET.SubElement(enc_el, "FileDigestAlgorithm")
    alg_el.text = "SHA256"

    xml_bytes = ET.tostring(root_el, encoding="utf-8", xml_declaration=True)

    # 4. Assemble final .intunewin outer ZIP file (official Microsoft IntuneWinPackage layout)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_STORED) as outer_zf:
        outer_zf.writestr("IntuneWinPackage/Contents/IntunePackage.intunewin", encrypted_blob)
        outer_zf.writestr("IntuneWinPackage/Metadata/Detection.xml", xml_bytes)

    return output_path


def main():
    parser = argparse.ArgumentParser(description="Package ShadowAudit for Microsoft Intune (.intunewin)")
    parser.add_argument("--source-dir", default="deploy/intune", help="Folder containing setup files and binary")
    parser.add_argument("--setup-file", default="install.ps1", help="Primary setup file name")
    parser.add_argument("--output", default="dist/shadow-audit.intunewin", help="Output .intunewin destination")
    args = parser.parse_args()

    src = Path(args.source_dir)
    out = Path(args.output)
    create_intunewin_package(src, args.setup_file, out)
    print(f"Successfully generated Microsoft Intune package:\n  -> {out.resolve()} ({out.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
