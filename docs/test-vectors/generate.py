#!/usr/bin/env python3
"""Generates docs/test-vectors/messaging-v1.json, the fixed test vectors of BlazorCrypto.Messaging v1.

This is a separate implementation of docs/messaging-design.md (sections 4 to 6), written against the design doc
with the Python `cryptography` package rather than against the C# code, so the browser tests that check the
library against these vectors compare two implementations. Every input is fixed, and ECDSA uses deterministic
nonces (RFC 6979), so running it again gives the same file byte for byte.

    python3 docs/test-vectors/generate.py

Needs cryptography 43 or later (for deterministic ECDSA).
"""

import base64
import hashlib
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VERSION = 0x01
FINGERPRINT_LABEL = b"BlazorCrypto.Messaging/v1/fingerprint"
SAFETY_NUMBER_LABEL = b"BlazorCrypto.Messaging/v1/safety-number"
SEAL_LABEL = b"BlazorCrypto.Messaging/v1/seal"
SIGN_LABEL = b"BlazorCrypto.Messaging/v1/sign"
NEXT_KEYS_LABEL = b"BlazorCrypto.Messaging/v1/next-keys"
ROTATION_LABEL = b"BlazorCrypto.Messaging/v1/rotation"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def seed(label: str) -> bytes:
    """32 fixed bytes for a named key or value, so every input is reproducible."""
    return hashlib.sha256(b"BlazorCrypto.Messaging test vectors/" + label.encode()).digest()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkcs8(key) -> bytes:
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


class X25519Ed25519:
    id = 0x01
    name = "X25519Ed25519"

    @staticmethod
    def signing_key(label):
        return ed25519.Ed25519PrivateKey.from_private_bytes(seed(label))

    @staticmethod
    def agreement_key(label):
        return x25519.X25519PrivateKey.from_private_bytes(seed(label))

    @staticmethod
    def public_bytes(key) -> bytes:
        return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @staticmethod
    def sign(key, data: bytes) -> bytes:
        return key.sign(data)

    @staticmethod
    def agree(private, public: bytes) -> bytes:
        return private.exchange(x25519.X25519PublicKey.from_public_bytes(public))


class P256:
    id = 0x02
    name = "P256"

    @staticmethod
    def _key(label):
        scalar = int.from_bytes(seed(label), "big") % (P256_ORDER - 1) + 1
        return ec.derive_private_key(scalar, ec.SECP256R1())

    signing_key = _key
    agreement_key = _key

    @staticmethod
    def public_bytes(key) -> bytes:
        return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    @staticmethod
    def sign(key, data: bytes) -> bytes:
        # Web Crypto's ECDSA signatures are IEEE P1363 (r || s), not DER.
        der = key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    @staticmethod
    def agree(private, public: bytes) -> bytes:
        return private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public))


class Identity:
    def __init__(self, suite, name, next_identity=None):
        self.suite = suite
        self.signing = suite.signing_key(f"{suite.name}/{name}/signing")
        self.agreement = suite.agreement_key(f"{suite.name}/{name}/agreement")
        self.signing_public = suite.public_bytes(self.signing)
        self.agreement_public = suite.public_bytes(self.agreement)
        # Section 4, "Encoding": version || suite || signing public key || agreement public key.
        self.keys_encoding = bytes([VERSION, suite.id]) + self.signing_public + self.agreement_public
        if next_identity is None:
            self.encoding = self.keys_encoding
        else:
            # Section 4.1: version 0x02 adds SHA-256(label || the next keys, encoded without a commitment).
            commitment = hashlib.sha256(NEXT_KEYS_LABEL + next_identity.keys_encoding).digest()
            self.encoding = bytes([0x02, suite.id]) + self.signing_public + self.agreement_public + commitment
        # Section 4, "Fingerprint and safety number".
        self.fingerprint = hashlib.sha256(FINGERPRINT_LABEL + self.encoding).digest()

    def to_json(self):
        return {
            "publicIdentity": b64url(self.encoding),
            "fingerprint": self.fingerprint.hex(),
            "signingPrivateKeyPkcs8": pkcs8(self.signing).hex(),
            "agreementPrivateKeyPkcs8": pkcs8(self.agreement).hex(),
        }


def safety_number(a: Identity, b: Identity) -> str:
    first, second = sorted([a.fingerprint, b.fingerprint])
    digest = hashlib.sha512(SAFETY_NUMBER_LABEL + first + second).digest()
    groups = [int.from_bytes(digest[i * 5:(i + 1) * 5], "big") % 100_000 for i in range(12)]
    return " ".join(f"{g:05d}" for g in groups)


def padme(length: int) -> int:
    if length < 2:
        return length
    e = length.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    return (length + mask) & ~mask


def seal(suite, sender: Identity, recipients: list, case: dict) -> bytes:
    content = case["content"]
    attachments = case["attachments"]
    ephemeral = suite.agreement_key(f"{suite.name}/{case['name']}/ephemeral")
    ephemeral_public = suite.public_bytes(ephemeral)
    content_key, content_iv = case["contentKey"], case["contentIv"]

    # 6.1 header and presence mask, then 6.2: one stanza per recipient wrapping the content key, then the content IV.
    header = bytes([VERSION, suite.id, case.get("flags", 0x00), len(recipients)]) + ephemeral_public
    mask = bytearray((len(recipients) + 7) // 8)
    for i in range(len(recipients)):
        mask[i // 8] |= 1 << (i % 8)
    hints = bool(case.get("flags", 0) & 0x02)
    stanzas = []
    for recipient in recipients:
        shared = suite.agree(ephemeral, recipient.agreement_public)
        # 6.2: key-encryption key (32) || its IV (12) || recipient hint (4). HKDF output is prefix-stable, so a
        # message without hints uses the same key and IV and ignores the last 4 bytes.
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=48,
            salt=ephemeral_public + recipient.agreement_public,
            info=SEAL_LABEL + bytes([suite.id]),
        ).derive(shared)
        if hints:
            # 6.2.1: hint || wrapped key, with the hint in the stanza's associated data.
            hint = okm[44:48]
            stanzas.append(hint + AESGCM(okm[:32]).encrypt(okm[32:44], content_key, header + hint))
        else:
            stanzas.append(AESGCM(okm[:32]).encrypt(okm[32:44], content_key, header))

    # 6.3 body.
    body = struct.pack(">I", len(content)) + content + struct.pack(">H", len(attachments))
    for attachment in attachments:
        body += struct.pack(">I", len(attachment)) + attachment

    # 6.4 signature.
    message_id = case["messageId"]
    sent_at = struct.pack(">q", case["sentAt"])
    recipient_fingerprints = b"".join(r.fingerprint for r in recipients)
    signed = (SIGN_LABEL + header + content_iv + recipient_fingerprints + sender.fingerprint + message_id + sent_at
              + hashlib.sha256(body).digest())
    signature = suite.sign(sender.signing, signed)
    assert len(signature) == 64

    inner = message_id + sent_at + sender.fingerprint + signature + recipient_fingerprints + body
    if case["padding"] == "Padme":
        inner += bytes(padme(len(inner)) - len(inner))
    # 6.5: a removed recipient's stanza is left out and its mask bit cleared; nothing else changes.
    for index in case.get("removed", []):
        mask[index // 8] &= ~(1 << (index % 8)) & 0xFF
    present = b"".join(stanza for i, stanza in enumerate(stanzas) if i not in case.get("removed", []))
    ciphertext = AESGCM(content_key).encrypt(content_iv, inner, header + content_iv)
    return header + bytes(mask) + present + content_iv + ciphertext


def kek(secret: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(secret.encode())


def wrap(kek_bytes: bytes, key, header: bytes, role: bytes, iv: bytes) -> bytes:
    """One wrapKey("pkcs8") result: IV || length || AES-GCM(kek, aad = header || role, pkcs8)."""
    wrapped = AESGCM(kek_bytes).encrypt(iv, pkcs8(key), header + role)
    return iv + struct.pack(">H", len(wrapped)) + wrapped


def password_backup(identity: Identity, label: str) -> dict:
    """Sections 5.3 and 5.4."""
    password = "correct horse battery staple"
    iterations = 100_000
    salt = seed(f"{label}/salt")[:16]
    header = (bytes([VERSION, 0x02]) + struct.pack(">H", len(identity.encoding)) + identity.encoding
              + bytes([0x01]) + struct.pack(">I", iterations) + salt)
    k = kek(password, salt, iterations)
    blob = (header
            + wrap(k, identity.signing, header, b"signing", seed(f"{label}/signing-iv")[:12])
            + wrap(k, identity.agreement, header, b"agreement", seed(f"{label}/agreement-iv")[:12]))
    return {"password": password, "iterations": iterations, "blob": b64url(blob)}


def statement(kind: int, issued_at: int, identity: Identity, successor: bytes, signers: list) -> bytes:
    """Section 4.2: version || kind || issued at || identity || successor || signatures."""
    body = (bytes([0x01, kind]) + struct.pack(">q", issued_at)
            + struct.pack(">H", len(identity.encoding)) + identity.encoding
            + struct.pack(">H", len(successor)) + successor)
    return body + b"".join(identity.suite.sign(signer.signing, ROTATION_LABEL + body) for signer in signers)


def rotation_vectors(suite, fixed: Identity) -> dict:
    """Sections 4.1 and 4.2: a chain rotating-0 -> rotating-1 (which commits to rotating-2), and revocations."""
    issued_at = 1_766_000_678_901
    r2 = Identity(suite, "rotating-2")
    r1 = Identity(suite, "rotating-1", next_identity=r2)
    r0 = Identity(suite, "rotating-0", next_identity=r1)

    # The password backup of rotating-0 (5.3, 5.4) also holds its next keys, rotating-1's, after the salt.
    label = f"{suite.name}/rotating-password"
    password = "correct horse battery staple"
    iterations = 100_000
    salt = seed(f"{label}/salt")[:16]
    header = (bytes([VERSION, 0x02]) + struct.pack(">H", len(r0.encoding)) + r0.encoding
              + bytes([0x01]) + struct.pack(">I", iterations) + salt
              + struct.pack(">H", len(r1.keys_encoding)) + r1.keys_encoding)
    k = kek(password, salt, iterations)
    blob = (header
            + wrap(k, r0.signing, header, b"signing", seed(f"{label}/signing-iv")[:12])
            + wrap(k, r0.agreement, header, b"agreement", seed(f"{label}/agreement-iv")[:12])
            + wrap(k, r1.signing, header, b"next-signing", seed(f"{label}/next-signing-iv")[:12])
            + wrap(k, r1.agreement, header, b"next-agreement", seed(f"{label}/next-agreement-iv")[:12]))

    return {
        "issuedAt": issued_at,
        "rotating0": r0.to_json(),
        "rotating1": r1.to_json(),
        "rotating2": r2.to_json(),
        # rotating-0 rotates to rotating-1, signed by both.
        "rotate": statement(0x01, issued_at, r0, r1.encoding, [r0, r1]).hex(),
        # rotating-1 is revoked, naming and signed by its committed keys, rotating-2's.
        "revokeRotatable": statement(0x02, issued_at, r1, r2.keys_encoding, [r1, r2]).hex(),
        # The sender, which isn't rotatable, revokes itself with its own key.
        "revokeFixed": statement(0x02, issued_at, fixed, b"", [fixed]).hex(),
        "passwordBackup": {"password": password, "iterations": iterations, "blob": b64url(blob)},
    }


def pin_protected(identity: Identity, label: str) -> dict:
    """Sections 5.2 and 5.4."""
    pin = "246810"
    iterations = 100_000
    device_key = seed(f"{label}/device-key")
    device_key_id = seed(f"{label}/device-key-id")[:16]
    salt = seed(f"{label}/salt")[:16]
    header = (bytes([VERSION, 0x01]) + struct.pack(">H", len(identity.encoding)) + identity.encoding
              + device_key_id + struct.pack(">I", iterations) + salt)
    k = kek(pin, salt, iterations)
    inner = (wrap(k, identity.signing, header, b"signing", seed(f"{label}/signing-iv")[:12])
             + wrap(k, identity.agreement, header, b"agreement", seed(f"{label}/agreement-iv")[:12]))
    outer_iv = seed(f"{label}/outer-iv")[:12]
    blob = header + outer_iv + AESGCM(device_key).encrypt(outer_iv, inner, header)
    return {
        "pin": pin,
        "iterations": iterations,
        "deviceKeyId": device_key_id.hex(),
        "deviceKey": device_key.hex(),
        "blob": b64url(blob),
    }


def suite_vectors(suite) -> dict:
    alice = Identity(suite, "alice")
    bob = Identity(suite, "bob")
    cases = [
        {
            "name": "text",
            "content": "Hello, Bob! \U0001F44B".encode(),
            "attachments": [],
            "padding": "None",
            "recipients": ["recipient"],
            "messageId": seed(f"{suite.name}/text/message-id")[:16],
            "sentAt": 1_766_000_000_000,
        },
        {
            "name": "attachment-padme",
            "content": b'{"caption":"a tiny image"}',
            "attachments": [seed(f"{suite.name}/attachment") * 4, b""],
            "padding": "Padme",
            "recipients": ["recipient"],
            "messageId": seed(f"{suite.name}/attachment-padme/message-id")[:16],
            "sentAt": 1_766_000_123_456,
        },
        {
            # Sealed with IncludeSender: the sender is appended to the recipients and can open it too.
            "name": "to-recipient-and-sender",
            "content": b'{"text":"a copy for me too"}',
            "attachments": [],
            "padding": "None",
            "recipients": ["recipient", "sender"],
            "messageId": seed(f"{suite.name}/to-recipient-and-sender/message-id")[:16],
            "sentAt": 1_766_000_234_567,
        },
        {
            # The same kind of message with the recipient (position 0) removed: only the sender can open it.
            "name": "recipient-removed",
            "content": b'{"text":"hidden from the recipient"}',
            "attachments": [],
            "padding": "None",
            "recipients": ["recipient", "sender"],
            "removed": [0],
            "messageId": seed(f"{suite.name}/recipient-removed/message-id")[:16],
            "sentAt": 1_766_000_345_678,
        },
        {
            # Sealed with RecipientHints (flag 0x02): each stanza starts with a 4-byte hint.
            "name": "recipient-hints",
            "flags": 0x02,
            "content": b'{"text":"find your stanza by its hint"}',
            "attachments": [],
            "padding": "None",
            "recipients": ["recipient", "sender"],
            "messageId": seed(f"{suite.name}/recipient-hints/message-id")[:16],
            "sentAt": 1_766_000_567_890,
        },
    ]
    parties = {"sender": alice, "recipient": bob}
    for case in cases:
        # Random in the library; fixed here, and filled in this order (content key, content IV, message ID).
        case["contentKey"] = seed(f"{suite.name}/{case['name']}/content-key")
        case["contentIv"] = seed(f"{suite.name}/{case['name']}/content-iv")[:12]

    messages = []
    for case in cases:
        sealed = seal(suite, alice, [parties[r] for r in case["recipients"]], case)
        ephemeral = suite.agreement_key(f"{suite.name}/{case['name']}/ephemeral")
        messages.append({
            "name": case["name"],
            "content": case["content"].hex(),
            "attachments": [a.hex() for a in case["attachments"]],
            "padding": case["padding"],
            "recipients": case["recipients"],
            "removed": case.get("removed", []),
            "recipientHints": bool(case.get("flags", 0) & 0x02),
            "contentKey": case["contentKey"].hex(),
            "contentIv": case["contentIv"].hex(),
            "messageId": case["messageId"].hex(),
            "sentAt": case["sentAt"],
            "ephemeralPublicKey": suite.public_bytes(ephemeral).hex(),
            "ephemeralPrivateKeyPkcs8": pkcs8(ephemeral).hex(),
            "sealed": sealed.hex(),
        })

    # 6.8: Bob discloses the to-recipient-and-sender message to a moderator. The key message is an ordinary sealed
    # message from Bob to the moderator, flagged 0x01, whose content is 0x01 || content key || SHA-256(original).
    moderator = Identity(suite, "moderator")
    disclosed_case = next(c for c in cases if c["name"] == "to-recipient-and-sender")
    disclosed = seal(suite, alice, [parties[r] for r in disclosed_case["recipients"]], disclosed_case)
    header_length = 4 + len(alice.agreement_public)
    mask_length = (len(disclosed_case["recipients"]) + 7) // 8
    stanzas_length = len(disclosed_case["recipients"]) * (32 + 16)
    original = disclosed[:header_length] + disclosed[header_length + mask_length + stanzas_length:]
    key_case = {
        "name": "disclosure",
        "flags": 0x01,
        "content": bytes([0x01]) + disclosed_case["contentKey"] + hashlib.sha256(original).digest(),
        "attachments": [],
        "padding": "None",
        "messageId": seed(f"{suite.name}/disclosure/message-id")[:16],
        "sentAt": 1_766_000_456_789,
        "contentKey": seed(f"{suite.name}/disclosure/content-key"),
        "contentIv": seed(f"{suite.name}/disclosure/content-iv")[:12],
    }
    key_message = seal(suite, bob, [moderator], key_case)
    disclosure_ephemeral = suite.agreement_key(f"{suite.name}/disclosure/ephemeral")
    disclosure = {
        "message": disclosed_case["name"],
        "discloser": "recipient",
        "moderator": moderator.to_json(),
        "contentKey": key_case["contentKey"].hex(),
        "contentIv": key_case["contentIv"].hex(),
        "disclosureId": key_case["messageId"].hex(),
        "disclosedAt": key_case["sentAt"],
        "ephemeralPublicKey": suite.public_bytes(disclosure_ephemeral).hex(),
        "ephemeralPrivateKeyPkcs8": pkcs8(disclosure_ephemeral).hex(),
        "original": original.hex(),
        "keyMessage": key_message.hex(),
        "package": (bytes([0xD1]) + struct.pack(">I", len(key_message)) + key_message + original).hex(),
    }

    return {
        "suite": suite.name,
        "suiteId": suite.id,
        "sender": alice.to_json(),
        "recipient": bob.to_json(),
        "safetyNumber": safety_number(alice, bob),
        "messages": messages,
        "passwordBackup": password_backup(alice, f"{suite.name}/password"),
        "pinProtected": pin_protected(alice, f"{suite.name}/pin"),
        "disclosure": disclosure,
        "rotation": rotation_vectors(suite, alice),
    }


def main():
    vectors = {
        "description": "Fixed test vectors for BlazorCrypto.Messaging v1 (docs/messaging-design.md). "
                       "Messages are sealed by the sender to the parties in recipients, in that order, then the recipients at the positions in removed are removed. disclosure is the recipient disclosing the named message to moderator (section 6.8). "
                       "rotation is a chain of rotatable identities with a rotation, two revocations and a backup (sections 4.1 and 4.2). Byte strings are hex, except "
                       "publicIdentity and blob, which are base64url without padding as the library writes them. "
                       "Ed25519 and these RFC 6979 ECDSA signatures are deterministic; Web Crypto's ECDSA is not, "
                       "so a P-256 message sealed in a browser differs from these in its signature and ciphertext.",
        "generator": "docs/test-vectors/generate.py",
        "suites": [suite_vectors(X25519Ed25519), suite_vectors(P256)],
    }
    path = Path(__file__).with_name("messaging-v1.json")
    path.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
