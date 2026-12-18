"""The encrypted wrapper a collection bundle travels in.

A bundle is a customer's entire configuration - every rule, address object, administrator and
authentication profile on the estate. It leaves their network as a file they email or upload, so
it is encrypted to a key only this deployment holds.

WHY THESE PRIMITIVES. The customer end is Windows PowerShell 5.1 on .NET Framework, which has
neither `AesGcm` nor `ImportSubjectPublicKeyInfo`. That rules out AEAD in one pass and rules out
handing the script a PEM. What is left and is sound: AES-256-CBC for the payload, HMAC-SHA256
over the ciphertext for integrity, and RSA-OAEP-SHA256 to wrap the keys - with the public key
given to the script as raw modulus and exponent, which `RSAParameters` takes directly.

ENCRYPT-THEN-MAC, VERIFIED BEFORE ANY PLAINTEXT IS PRODUCED. `decrypt_to_path` reads the file
twice: once to check the tag, once to decrypt. A single streaming pass would be cheaper and would
hand a parser attacker-chosen bytes before the tag at the end of the file was ever checked, which
is the mistake this construction exists to avoid.

WHAT THIS DOES AND DOES NOT GIVE. Confidentiality in transit, and detection of tampering. NOT
proof of origin: anyone holding the public key - which is baked into a script the customer has -
can produce an envelope this deployment will open. An ingested bundle is trusted exactly as far
as the person who sent it, the same as the plaintext archive it replaces.

LAYOUT. Magic line, then one line of JSON, then the IV, then ciphertext, then the 32-byte tag:

    OPTIVEDGE-BUNDLE-1\\n
    {"format":...,"key_id":...,"wrapped_key":...}\\n
    <16 byte IV><ciphertext><32 byte HMAC-SHA256>

The header is a line of JSON rather than a packed struct so that a bundle which cannot be opened
can still be IDENTIFIED - which deployment's key it wants, and by which script version - by
reading the first two lines of the file.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

#: The first line of an encrypted bundle. Version here, not only in the JSON, so the format can
#: change shape - not merely fields - without a reader having to parse the old shape to find out.
MAGIC = b"OPTIVEDGE-BUNDLE-1"

FORMAT_NAME = "optivedge-collection-bundle"
FORMAT_VERSION = 1

CIPHER_NAME = "AES-256-CBC"
MAC_NAME = "HMAC-SHA256"
KEY_WRAP_NAME = "RSA-OAEP-SHA256"

#: 3072-bit RSA. 2048 would do for the lifetime of an engagement; 3072 costs one extra second at
#: generation, happens once per environment, and removes the question.
KEY_SIZE_BITS = 3072

IV_BYTES = 16
TAG_BYTES = 32
#: One 64-byte secret is wrapped, then split: first 32 bytes encrypt, last 32 authenticate.
#: Separate keys for the two jobs, from one RSA operation.
SECRET_BYTES = 64

#: A header longer than this is not a header. Read before anything is trusted, so it needs a
#: ceiling that does not depend on the file being well formed.
MAX_HEADER_BYTES = 64 * 1024

_READ_CHUNK = 1024 * 1024


class EnvelopeError(Exception):
    """This file is not an envelope this deployment can open. Carries text for the page."""


@dataclass(frozen=True)
class EnvelopeHeader:
    """What the first two lines of an encrypted bundle say about it."""

    key_id: str
    wrapped_key: bytes
    cipher: str
    mac: str
    key_wrap: str
    version: int
    script_version: str
    #: Where the IV starts - everything before it is the header, and the HMAC covers it.
    body_offset: int

    @property
    def header_bytes_length(self) -> int:
        return self.body_offset


def looks_encrypted(path: str) -> bool:
    """True if this file begins with the envelope magic. Cheap, and never raises."""
    try:
        with open(path, "rb") as handle:
            return handle.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def read_header(handle: BinaryIO) -> EnvelopeHeader:
    """Parse the magic and JSON header from an open file positioned at its start."""
    handle.seek(0)
    first = handle.readline(MAX_HEADER_BYTES)
    if first.rstrip(b"\r\n") != MAGIC:
        raise EnvelopeError(
            "this file is not an encrypted OptivEdge bundle (it does not begin with the "
            "bundle marker)")
    line = handle.readline(MAX_HEADER_BYTES)
    if not line.endswith(b"\n"):
        raise EnvelopeError("the envelope header is truncated or not a single line of JSON")
    try:
        header = json.loads(line.rstrip(b"\r\n").decode("utf-8"))
    except Exception as exc:
        raise EnvelopeError(f"the envelope header is not readable JSON: {exc}") from exc
    if not isinstance(header, dict):
        raise EnvelopeError("the envelope header does not hold an object")

    if header.get("format") != FORMAT_NAME:
        raise EnvelopeError(
            f"this envelope declares format {header.get('format')!r}, which is not a collection "
            f"bundle")
    version = header.get("version")
    if version != FORMAT_VERSION:
        raise EnvelopeError(
            f"this envelope declares version {version!r}, which this version of OptivEdge does "
            f"not read (it reads {FORMAT_VERSION})")
    # THE ALGORITHMS ARE CHECKED, NOT READ. Choosing a cipher from a field in the file being
    # opened is how a reader gets talked into a weaker one; this reader implements exactly one
    # construction and refuses anything that claims to be another.
    for field, declared, expected in (
        ("cipher", header.get("cipher"), CIPHER_NAME),
        ("mac", header.get("mac"), MAC_NAME),
        ("key_wrap", header.get("key_wrap"), KEY_WRAP_NAME),
    ):
        if declared != expected:
            raise EnvelopeError(
                f"this envelope declares {field} {declared!r}; this reader only opens "
                f"{expected}")

    key_id = str(header.get("key_id") or "").strip()
    if not key_id:
        raise EnvelopeError("the envelope names no key, so there is no way to tell which "
                            "collection key it was encrypted to")
    try:
        wrapped = base64.b64decode(str(header.get("wrapped_key") or ""), validate=True)
    except Exception as exc:
        raise EnvelopeError(f"the envelope's wrapped key is not valid base64: {exc}") from exc
    if not wrapped:
        raise EnvelopeError("the envelope carries no wrapped key")

    return EnvelopeHeader(
        key_id=key_id,
        wrapped_key=wrapped,
        cipher=str(header.get("cipher")),
        mac=str(header.get("mac")),
        key_wrap=str(header.get("key_wrap")),
        version=int(version),
        script_version=str(header.get("script_version") or ""),
        body_offset=handle.tell(),
    )


def peek_header(path: str) -> EnvelopeHeader:
    """The header of an envelope on disk, for naming which key a file wants before opening it."""
    with open(path, "rb") as handle:
        return read_header(handle)


def _unwrap_secret(header: EnvelopeHeader, private_key_pem: bytes) -> tuple[bytes, bytes]:
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    except Exception as exc:
        raise EnvelopeError(f"the stored collection key could not be loaded: {exc}") from exc
    try:
        secret = private_key.decrypt(
            header.wrapped_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
    except Exception as exc:
        # DELIBERATELY NOT THE LIBRARY'S TEXT. An unwrap failure means the wrong key or a
        # corrupted header, and neither is helped by a padding diagnostic.
        raise EnvelopeError(
            f"this bundle could not be opened with collection key {header.key_id}. Either it was "
            f"encrypted to a different key or the file is damaged."
        ) from exc
    if len(secret) != SECRET_BYTES:
        raise EnvelopeError("the envelope's wrapped key is the wrong length")
    return secret[: SECRET_BYTES // 2], secret[SECRET_BYTES // 2:]


def _verify(handle: BinaryIO, header: EnvelopeHeader, mac_key: bytes, total: int) -> int:
    """Check the tag over header + IV + ciphertext. Returns the ciphertext length.

    THE WHOLE FILE IS AUTHENTICATED BEFORE ONE BYTE IS DECRYPTED. The tag sits at the end, so
    this is a full read; the alternative is writing unverified plaintext to disk and hoping the
    caller honors a failure reported afterwards.
    """
    body = total - header.body_offset
    cipher_len = body - IV_BYTES - TAG_BYTES
    if cipher_len <= 0 or cipher_len % 16:
        raise EnvelopeError(
            "the encrypted bundle is truncated - it is too short to hold a payload and its "
            "integrity tag")

    handle.seek(0)
    mac = hmac.new(mac_key, digestmod=hashlib.sha256)
    mac.update(handle.read(header.body_offset + IV_BYTES))
    remaining = cipher_len
    while remaining:
        chunk = handle.read(min(_READ_CHUNK, remaining))
        if not chunk:
            raise EnvelopeError("the encrypted bundle ended early while being verified")
        mac.update(chunk)
        remaining -= len(chunk)
    tag = handle.read(TAG_BYTES)
    if not hmac.compare_digest(mac.digest(), tag):
        raise EnvelopeError(
            "this bundle failed its integrity check. It was changed, truncated or corrupted "
            "after the collection script produced it - ask for it to be sent again.")
    return cipher_len


def decrypt_to_path(source_path: str, dest_path: str, private_key_pem: bytes) -> EnvelopeHeader:
    """Decrypt an envelope to `dest_path`. Removes a partial output if anything fails."""
    total = os.path.getsize(source_path)
    try:
        with open(source_path, "rb") as handle:
            header = read_header(handle)
            aes_key, mac_key = _unwrap_secret(header, private_key_pem)
            cipher_len = _verify(handle, header, mac_key, total)

            handle.seek(header.body_offset)
            iv = handle.read(IV_BYTES)
            decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
            remaining = cipher_len
            with open(dest_path, "wb") as out:
                # PKCS7 PADDING IS STRIPPED FROM THE LAST BLOCK ONLY, and the whole final block is
                # held back until the length is known: writing it and truncating afterwards would
                # leave padding bytes in the file if the process died between the two.
                held = b""
                while remaining:
                    chunk = handle.read(min(_READ_CHUNK, remaining))
                    remaining -= len(chunk)
                    plain = decryptor.update(chunk)
                    if plain:
                        out.write(held)
                        held = plain[-16:]
                        if len(plain) > 16:
                            out.write(plain[:-16])
                        # `held` is always the last whole block seen, so the loop never writes a
                        # block it might still have to unpad.
                        continue
                held += decryptor.finalize()
                if len(held) != 16:
                    raise EnvelopeError("the decrypted payload does not end on a block boundary")
                pad = held[-1]
                if not 1 <= pad <= 16 or held[-pad:] != bytes([pad]) * pad:
                    raise EnvelopeError(
                        "the decrypted payload's padding is malformed, which should not be "
                        "possible on a bundle that passed its integrity check")
                out.write(held[:-pad] if pad < 16 else b"")
    except Exception:
        try:
            os.unlink(dest_path)
        except OSError:
            pass
        raise
    return header


def encrypt_to_path(
    source_path: str,
    dest_path: str,
    key_id: str,
    modulus_b64: str,
    exponent_b64: str,
    *,
    script_version: str = "",
) -> None:
    """Write `source_path` as an envelope. THE REFERENCE IMPLEMENTATION OF WHAT THE SCRIPT DOES.

    The customer end is PowerShell, so this is not on the path a real bundle takes. It exists
    because the two ends have to agree byte for byte, and a format with only one implementation
    is a format nobody has checked: the test suite drives every edge case through this, and one
    committed fixture produced by REAL Windows PowerShell pins this to what the script actually
    writes. If the script and this function ever disagree, that fixture is what notices.
    """
    numbers = rsa.RSAPublicNumbers(
        e=int.from_bytes(base64.b64decode(exponent_b64), "big"),
        n=int.from_bytes(base64.b64decode(modulus_b64), "big"),
    )
    public_key = numbers.public_key()

    secret = os.urandom(SECRET_BYTES)
    aes_key, mac_key = secret[: SECRET_BYTES // 2], secret[SECRET_BYTES // 2:]
    wrapped = public_key.encrypt(
        secret,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )

    header = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "cipher": CIPHER_NAME,
        "mac": MAC_NAME,
        "key_wrap": KEY_WRAP_NAME,
        "key_id": key_id,
        "script_version": script_version,
        "wrapped_key": base64.b64encode(wrapped).decode("ascii"),
    }
    header_bytes = MAGIC + b"\n" + json.dumps(header, separators=(",", ":")).encode("utf-8") + b"\n"

    iv = os.urandom(IV_BYTES)
    encryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    mac = hmac.new(mac_key, digestmod=hashlib.sha256)
    mac.update(header_bytes)
    mac.update(iv)

    with open(source_path, "rb") as src, open(dest_path, "wb") as out:
        out.write(header_bytes)
        out.write(iv)
        while True:
            chunk = src.read(_READ_CHUNK)
            if not chunk:
                break
            if len(chunk) % 16:
                # The last short read gets PKCS7 padding; everything before it is block aligned
                # because _READ_CHUNK is.
                pad = 16 - (len(chunk) % 16)
                chunk = chunk + bytes([pad]) * pad
                piece = encryptor.update(chunk)
                mac.update(piece)
                out.write(piece)
                break
            piece = encryptor.update(chunk)
            mac.update(piece)
            out.write(piece)
        if src.tell() % 16 == 0:
            # A SOURCE THAT IS A WHOLE NUMBER OF BLOCKS STILL GETS A FULL PADDING BLOCK. PKCS7 is
            # unambiguous only because it always adds something; omitting it here would produce a
            # payload the script's own output never has, and the reader would reject it.
            piece = encryptor.update(bytes([16]) * 16)
            mac.update(piece)
            out.write(piece)
        piece = encryptor.finalize()
        if piece:  # pragma: no cover - CBC finalize is empty for aligned input
            mac.update(piece)
            out.write(piece)
        out.write(mac.digest())


# --------------------------------------------------------------------------------------------
# Key generation, and the form the script needs
# --------------------------------------------------------------------------------------------

def generate_keypair() -> tuple[bytes, str, str]:
    """A new RSA keypair: the private key as PKCS8 PEM, and the public modulus and exponent.

    Modulus and exponent rather than a PEM because the customer end is .NET Framework, where
    `RSAParameters` takes raw bytes and there is no `ImportSubjectPublicKeyInfo` to take a PEM.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE_BITS)
    numbers = key.public_key().public_numbers()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return pem, _b64_int(numbers.n), _b64_int(numbers.e)


def _b64_int(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.b64encode(raw).decode("ascii")


def public_key_literal(key_id: str, modulus_b64: str, exponent_b64: str) -> str:
    """The one-line value substituted into the script for its public key.

    `key_id|modulus|exponent`, because the script has to split it with the PowerShell 5.1 it is
    limited to and three base64 fields separated by a character base64 cannot contain is less to
    get wrong than JSON parsing inside a generated string literal.
    """
    for part in (key_id, modulus_b64, exponent_b64):
        if "|" in part or "'" in part:
            raise ValueError("a public key field may not hold a pipe or a quote")
    return f"{key_id}|{modulus_b64}|{exponent_b64}"


__all__ = [
    "CIPHER_NAME",
    "EnvelopeError",
    "EnvelopeHeader",
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "KEY_SIZE_BITS",
    "KEY_WRAP_NAME",
    "MAC_NAME",
    "MAGIC",
    "decrypt_to_path",
    "encrypt_to_path",
    "generate_keypair",
    "looks_encrypted",
    "peek_header",
    "public_key_literal",
    "read_header",
]
