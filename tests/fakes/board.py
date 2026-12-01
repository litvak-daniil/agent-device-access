"""Pkarr records in Python for the flow tests' fakes and impostor: z-base-32, a TXT record, a signed payload.
The product's own code is Go (pkarr/, records/); this is the few lines a test needs to play a gateway or an impostor."""

import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

Z_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"
MAX_PAYLOAD_BYTES = 1072


def z_encode(data: bytes) -> str:
    bits = "".join(f"{byte:08b}" for byte in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(Z_ALPHABET[int(bits[i : i + 5], 2)] for i in range(0, len(bits), 5))


def z_decode(text: str) -> bytes:
    bits = "".join(f"{Z_ALPHABET.index(char):05b}" for char in text)
    return int(bits[: len(bits) // 8 * 8], 2).to_bytes(len(bits) // 8, "big")


def signable(timestamp_us: int, value: bytes) -> bytes:
    return f"3:seqi{timestamp_us}e1:v{len(value)}:".encode() + value


def payload_timestamp(payload: bytes) -> int:
    return int(struct.unpack(">Q", payload[64:72])[0])


def payload_checks(key: bytes, payload: bytes) -> bool:
    """The payload is signed by the key it is stored under (what a gateway checks before it takes a PUT)."""
    if not 72 <= len(payload) <= MAX_PAYLOAD_BYTES:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(payload[:64], signable(payload_timestamp(payload), payload[72:]))
    except (InvalidSignature, ValueError):
        return False
    return True


def txt_record(key: bytes, entries: list[str]) -> bytes:
    """TXT answers under _dap.<z-base-32 key>, one `key=value` string each (CONTRACT.md, "Board")."""
    packet = struct.pack(">HHHHHH", 0, 0x8000, 0, len(entries), 0, 0)
    for index, entry in enumerate(entries):
        text = entry.encode()
        name = b"".join(bytes([len(label)]) + label.encode() for label in ("_dap", z_encode(key))) + b"\x00"
        packet += (name if index == 0 else b"\xc0\x0c") + struct.pack(">HHIH", 16, 1, 300, 1 + len(text))
        packet += bytes([len(text)]) + text
    return packet


def signed_payload(signer: Ed25519PrivateKey, key: bytes, entries: list[str], timestamp_us: int) -> bytes:
    """A payload for the record of `key`, signed by `signer` (the key's own private key, or an impostor's)."""
    value = txt_record(key, entries)
    return signer.sign(signable(timestamp_us, value)) + struct.pack(">Q", timestamp_us) + value
