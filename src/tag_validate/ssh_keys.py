# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""Validation helpers for SSH public-key blobs."""

import struct

from cryptography.hazmat.primitives.asymmetric import ec

_ECDSA_KEY_CURVES = {
    b"ecdsa-sha2-nistp256": (b"nistp256", ec.SECP256R1(), 0, 65),
    b"ecdsa-sha2-nistp384": (b"nistp384", ec.SECP384R1(), 0, 97),
    b"ecdsa-sha2-nistp521": (b"nistp521", ec.SECP521R1(), 0, 133),
    b"sk-ecdsa-sha2-nistp256@openssh.com": (
        b"nistp256",
        ec.SECP256R1(),
        1,
        65,
    ),
}


def valid_ecdsa_public_key(public_key: bytes, key_name: bytes) -> bool:
    """Check that an ECDSA SSH key has a valid point on its named curve."""
    curve_details = _ECDSA_KEY_CURVES.get(key_name)
    if curve_details is None:
        return False
    expected_curve, curve, extra_fields, point_length = curve_details
    offset = 4 + len(key_name)
    fields = []
    try:
        for _ in range(2 + extra_fields):
            if offset + 4 > len(public_key):
                return False
            length = struct.unpack_from(">I", public_key, offset)[0]
            start = offset + 4
            end = start + length
            if end > len(public_key):
                return False
            fields.append(public_key[start:end])
            offset = end
    except struct.error:
        return False
    curve_name, point = fields[:2]
    if curve_name != expected_curve or offset != len(public_key):
        return False
    if len(point) != point_length or not point.startswith(b"\x04"):
        return False
    if any(not field for field in fields[2:]):
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(curve, point)
    except ValueError:
        return False
    return True
