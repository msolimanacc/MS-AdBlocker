#!/usr/bin/env python3
"""Pure-Python CRX3, XPI, and Chromium updates.xml packager & verifier.

Uses Python stdlib plus ``cryptography`` (no protobuf or browser binary needed).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any
from xml.sax.saxutils import quoteattr

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

CRX3_MAGIC = b"Cr24"
CRX3_VERSION = 3
CRX3_SIGNED_PREFIX = b"CRX3 SignedData\x00"


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("varint must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _decode_varint(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(buf):
            raise ValueError("Truncated varint in CRX3 header")
        byte = buf[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 63:
            raise ValueError("Varint overflow in CRX3 header")


def _encode_bytes_field(field_number: int, data: bytes) -> bytes:
    tag = (field_number << 3) | 2  # length-delimited wire type
    return _encode_varint(tag) + _encode_varint(len(data)) + data


def _parse_bytes_fields(buf: bytes) -> list[tuple[int, bytes]]:
    fields: list[tuple[int, bytes]] = []
    offset = 0
    end = len(buf)
    while offset < end:
        tag, offset = _decode_varint(buf, offset)
        field_number = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 2:
            length, offset = _decode_varint(buf, offset)
            if offset + length > end:
                raise ValueError(f"Truncated length-delimited field {field_number}")
            fields.append((field_number, buf[offset : offset + length]))
            offset += length
        elif wire_type == 0:
            _, offset = _decode_varint(buf, offset)
        elif wire_type == 1:
            offset += 8
            if offset > end:
                raise ValueError(f"Truncated 64-bit field {field_number}")
        elif wire_type == 5:
            offset += 4
            if offset > end:
                raise ValueError(f"Truncated 32-bit field {field_number}")
        else:
            raise ValueError(f"Unsupported protobuf wire type {wire_type}")
    return fields


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_or_create_rsa_key(key_path: Path) -> tuple[rsa.RSAPrivateKey, bytes]:
    """Load an RSA-2048 private key from PEM, or generate and save one if missing."""
    if key_path.exists():
        raw = key_path.read_bytes()
        private_key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError(f"Key at {key_path} is not an RSA private key")
    else:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_path.write_bytes(pem)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass

    public_key_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_key_der


def compute_crx_id(public_key_der: bytes) -> tuple[bytes, str]:
    """Return (16-byte raw crx_id, 32-char a-p Chromium Extension ID)."""
    crx_id = hashlib.sha256(public_key_der).digest()[:16]
    chars = []
    for byte in crx_id:
        chars.append(chr(ord("a") + (byte >> 4)))
        chars.append(chr(ord("a") + (byte & 0x0F)))
    return crx_id, "".join(chars)


def pack_crx3(zip_path: Path, crx_path: Path, key_path: Path) -> dict[str, Any]:
    """Pack a ZIP archive into a signed CRX3 package."""
    private_key, public_key_der = load_or_create_rsa_key(key_path)
    crx_id, extension_id = compute_crx_id(public_key_der)
    zip_bytes = zip_path.read_bytes()

    signed_header_data = _encode_bytes_field(1, crx_id)
    signing_input = (
        CRX3_SIGNED_PREFIX
        + struct.pack("<I", len(signed_header_data))
        + signed_header_data
        + zip_bytes
    )
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())

    proof = _encode_bytes_field(1, public_key_der) + _encode_bytes_field(2, signature)
    header = _encode_bytes_field(2, proof) + _encode_bytes_field(10000, signed_header_data)

    crx_path.parent.mkdir(parents=True, exist_ok=True)
    with crx_path.open("wb") as fh:
        fh.write(CRX3_MAGIC)
        fh.write(struct.pack("<II", CRX3_VERSION, len(header)))
        fh.write(header)
        fh.write(zip_bytes)

    return {
        "crxPath": str(crx_path),
        "extensionId": extension_id,
        "sizeBytes": crx_path.stat().st_size,
        "sha256": sha256_file(crx_path),
    }


def verify_crx3(crx_path: Path) -> dict[str, Any]:
    """Cryptographically verify a CRX3 package and its embedded manifest.json."""
    data = crx_path.read_bytes()
    if len(data) < 12:
        raise ValueError("CRX3 file is too short")

    magic = data[:4]
    if magic != CRX3_MAGIC:
        raise ValueError(f"Invalid CRX magic: {magic!r}")

    version, header_len = struct.unpack("<II", data[4:12])
    if version != CRX3_VERSION:
        raise ValueError(f"Unsupported CRX version: {version}")

    header_end = 12 + header_len
    if header_end > len(data):
        raise ValueError("CRX3 header length exceeds file size")

    header_bytes = data[12:header_end]
    zip_bytes = data[header_end:]

    header_fields = _parse_bytes_fields(header_bytes)
    proofs = [val for num, val in header_fields if num == 2]
    signed_headers = [val for num, val in header_fields if num == 10000]
    if not proofs:
        raise ValueError("CRX3 header missing sha256_with_rsa proof (field 2)")
    if not signed_headers:
        raise ValueError("CRX3 header missing signed_header_data (field 10000)")

    signed_header_data = signed_headers[0]
    signed_fields = _parse_bytes_fields(signed_header_data)
    crx_ids = [val for num, val in signed_fields if num == 1]
    if not crx_ids or len(crx_ids[0]) != 16:
        raise ValueError("CRX3 signed_header_data missing 16-byte crx_id")
    crx_id = crx_ids[0]

    signing_input = (
        CRX3_SIGNED_PREFIX
        + struct.pack("<I", len(signed_header_data))
        + signed_header_data
        + zip_bytes
    )

    verified_ext_id: str | None = None
    for proof_bytes in proofs:
        proof_fields = dict(_parse_bytes_fields(proof_bytes))
        pub_der = proof_fields.get(1)
        sig = proof_fields.get(2)
        if not pub_der or not sig:
            continue
        derived_id, ext_id = compute_crx_id(pub_der)
        if derived_id != crx_id:
            continue
        pub_key = serialization.load_der_public_key(pub_der)
        if not isinstance(pub_key, rsa.RSAPublicKey):
            continue
        pub_key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
        verified_ext_id = ext_id
        break

    if verified_ext_id is None:
        raise ValueError("CRX3 signature or crx_id verification failed")

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        if "manifest.json" not in zf.namelist():
            raise ValueError("CRX3 payload missing manifest.json")
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        if manifest.get("manifest_version") != 3:
            raise ValueError("CRX3 payload manifest_version must be 3")

    return {
        "valid": True,
        "version": version,
        "extensionId": verified_ext_id,
        "manifestVersion": manifest.get("manifest_version"),
        "extensionVersion": manifest.get("version"),
    }


def pack_xpi(zip_path: Path, xpi_path: Path) -> dict[str, Any]:
    """Package and validate a Firefox MV3 .xpi archive."""
    xpi_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(zip_path, xpi_path)

    with zipfile.ZipFile(xpi_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"Corrupt ZIP entry in XPI: {bad}")
        if "manifest.json" not in zf.namelist():
            raise ValueError("XPI missing manifest.json")
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))

    gecko_id = manifest.get("browser_specific_settings", {}).get("gecko", {}).get("id")
    if not gecko_id:
        raise ValueError("XPI manifest missing browser_specific_settings.gecko.id")
    if manifest.get("action", {}).get("default_area") != "navbar":
        raise ValueError("XPI manifest missing action.default_area='navbar'")
    dcp = manifest.get("browser_specific_settings", {}).get("gecko", {}).get("data_collection_permissions")
    required = dcp.get("required") if isinstance(dcp, dict) else None
    if not isinstance(required, list) or not required or not all(isinstance(item, str) and item for item in required):
        raise ValueError("XPI manifest missing browser_specific_settings.gecko.data_collection_permissions.required")

    return {
        "xpiPath": str(xpi_path),
        "geckoId": gecko_id,
        "sizeBytes": xpi_path.stat().st_size,
        "sha256": sha256_file(xpi_path),
    }


def generate_updates_xml(extension_id: str, version: str, codebase_url: str) -> str:
    """Return a valid Chromium gupdate protocol 2.0 XML manifest."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">\n'
        f"  <app appid={quoteattr(extension_id)}>\n"
        f"    <updatecheck codebase={quoteattr(codebase_url)} version={quoteattr(version)} />\n"
        "  </app>\n"
        "</gupdate>\n"
    )
