#!/usr/bin/env python3
"""Stdlib-only P-256 signing for Antelope R1 and WebAuthn signatures.

make_probe_tx signs K1 only, so the post-cut R1/WebAuthn gate (A11) needs
its own signer for the per-run openssl P-256 keys the fixture plants. This
module implements the curve math, RFC 6979 deterministic nonces, the
Antelope compact-signature and SIG_R1_/SIG_WA_ encodings, and enough DER
parsing to read an openssl genpkey EC private key. No third-party code and
no key material: callers pass scalars read from the private fixture dir.
The encodings mirror crates/pulsevm_crypto (r1.rs, webauthn.rs, k1/mod.rs).
"""

import hashlib
import hmac as hmac_module

# NIST P-256 domain parameters.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (GX, GY)


class SignerError(Exception):
    pass


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + A) * pow(2 * y1, P - 2, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def _mul(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def public_point(scalar):
    """Compressed 33-byte public point for a private scalar."""
    if not 1 <= scalar < N:
        raise SignerError("private scalar out of range")
    x, y = _mul(scalar, G)
    return bytes([0x03 if y & 1 else 0x02]) + x.to_bytes(32, "big")


def _rfc6979_nonce(scalar, digest):
    bx = scalar.to_bytes(32, "big")
    # bits2octets of the prehash for a 256-bit curve order.
    bh = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_module.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = hmac_module.new(k, v, hashlib.sha256).digest()
    k = hmac_module.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = hmac_module.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_module.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac_module.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_module.new(k, v, hashlib.sha256).digest()


def sign_prehash(scalar, digest):
    """Antelope 65-byte compact signature (header || r || s), low-S —
    exactly the form R1Signature::recover requires."""
    if len(digest) != 32:
        raise SignerError("digest must be 32 bytes")
    nonce = _rfc6979_nonce(scalar, digest)
    rx, ry = _mul(nonce, G)
    r = rx % N
    if r == 0:
        raise SignerError("degenerate signature r")
    z = int.from_bytes(digest, "big")
    s = (pow(nonce, N - 2, N) * (z + r * scalar)) % N
    if s == 0:
        raise SignerError("degenerate signature s")
    y_odd = ry & 1
    if s > N // 2:
        s = N - s
        y_odd ^= 1
    recovery = y_odd | (2 if rx >= N else 0)
    return bytes([31 + recovery]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def recover_point(digest, compact):
    """Compressed point that signed digest; the self-test's independent
    check that a signature recovers to the signer's key."""
    if len(compact) != 65 or not 27 <= compact[0] <= 34:
        raise SignerError("malformed compact signature")
    recovery = compact[0] - 31 if compact[0] >= 31 else compact[0] - 27
    r = int.from_bytes(compact[1:33], "big")
    s = int.from_bytes(compact[33:65], "big")
    x = r + (N if recovery & 2 else 0)
    if x >= P:
        raise SignerError("recovered x out of range")
    y_sq = (pow(x, 3, P) + A * x + B) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y & 1) != (recovery & 1):
        y = P - y
    z = int.from_bytes(digest, "big") % N
    r_inv = pow(r, N - 2, N)
    point = _mul(r_inv, _add(_mul(s, (x, y)), _mul(N - z, G)))
    if point is None:
        raise SignerError("recovery produced the identity")
    qx, qy = point
    return bytes([0x03 if qy & 1 else 0x02]) + qx.to_bytes(32, "big")


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58_checked(data, suffix):
    """fc encoding: base58(data || ripemd160(data || suffix)[:4])."""
    checksum = hashlib.new("ripemd160", data + suffix).digest()[:4]
    blob = data + checksum
    zeros = len(blob) - len(blob.lstrip(b"\x00"))
    value = int.from_bytes(blob, "big")
    encoded = ""
    while value:
        value, rem = divmod(value, 58)
        encoded = _B58[rem] + encoded
    return "1" * zeros + encoded


def b58_checked_decode(text, suffix):
    value = 0
    for char in text:
        if char not in _B58:
            raise SignerError("invalid base58 character")
        value = value * 58 + _B58.index(char)
    zeros = len(text) - len(text.lstrip("1"))
    body = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    blob = b"\x00" * zeros + body
    if len(blob) < 5:
        raise SignerError("base58 payload too short")
    data, checksum = blob[:-4], blob[-4:]
    if hashlib.new("ripemd160", data + suffix).digest()[:4] != checksum:
        raise SignerError("base58 checksum mismatch")
    return data


def sig_r1_string(compact):
    return "SIG_R1_" + b58_checked(compact, b"R1")


def _varuint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def sig_wa_string(compact, auth_data, client_json):
    payload = (compact + _varuint(len(auth_data)) + auth_data
               + _varuint(len(client_json)) + client_json)
    return "SIG_WA_" + b58_checked(payload, b"WA")


def webauthn_assertion(scalar, tx_digest, rpid, origin_host=None, challenge=None):
    """A software-authenticator SIG_WA_ for tx_digest, in the exact form
    WebAuthnSignature::recover validates: challenge binds the transaction
    digest, origin is https, auth data carries sha256(rpid), user-present
    flag 0x01 (the planted key's user-presence byte) and a zero counter."""
    import base64
    import json as json_module

    host = origin_host or rpid
    challenge_bytes = tx_digest if challenge is None else challenge
    client_json = json_module.dumps({
        "type": "webauthn.get",
        "challenge": base64.urlsafe_b64encode(challenge_bytes).rstrip(b"=").decode(),
        "origin": f"https://{host}",
    }, separators=(",", ":")).encode()
    auth_data = hashlib.sha256(rpid.encode()).digest() + b"\x01" + b"\x00" * 4
    signed_digest = hashlib.sha256(
        auth_data + hashlib.sha256(client_json).digest()).digest()
    compact = sign_prehash(scalar, signed_digest)
    return sig_wa_string(compact, auth_data, client_json)


def _read_tlv(data, pos):
    if pos + 2 > len(data):
        raise SignerError("truncated DER")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 2 or pos + count > len(data):
            raise SignerError("unsupported DER length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise SignerError("truncated DER value")
    return tag, data[pos:pos + length], pos + length


def _children(sequence_value):
    items = []
    pos = 0
    while pos < len(sequence_value):
        tag, value, pos = _read_tlv(sequence_value, pos)
        items.append((tag, value))
    return items


def scalar_from_pem(pem_text):
    """Private scalar from an openssl genpkey P-256 PEM (PKCS#8 wrapping a
    SEC1 ECPrivateKey). Only the structure openssl emits is accepted."""
    import base64

    lines = [line.strip() for line in pem_text.splitlines()
             if line.strip() and not line.startswith("-----")]
    try:
        der = base64.b64decode("".join(lines), validate=True)
    except ValueError as exc:
        raise SignerError(f"invalid PEM base64: {exc}") from exc
    tag, outer, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise SignerError("not a PKCS#8 sequence")
    fields = _children(outer)
    octets = [value for field_tag, value in fields if field_tag == 0x04]
    if len(octets) != 1:
        raise SignerError("PKCS#8 private key octet string not found")
    tag, sec1, end = _read_tlv(octets[0], 0)
    if tag != 0x30 or end != len(octets[0]):
        raise SignerError("not a SEC1 sequence")
    inner = _children(sec1)
    scalars = [value for field_tag, value in inner if field_tag == 0x04]
    if len(scalars) != 1 or len(scalars[0]) != 32:
        raise SignerError("SEC1 private scalar not found")
    scalar = int.from_bytes(scalars[0], "big")
    if not 1 <= scalar < N:
        raise SignerError("private scalar out of range")
    return scalar
