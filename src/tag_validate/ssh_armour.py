# SPDX-FileCopyrightText: 2026 Linux Foundation
# SPDX-License-Identifier: Apache-2.0

"""Decode an SSH signature block from an armoured tag object."""

import base64
import binascii
import logging

logger = logging.getLogger("tag_validate.signature")

SSH_SIG_HEADER = "-----BEGIN SSH SIGNATURE-----"
SSH_SIG_FOOTER = "-----END SSH SIGNATURE-----"

# Wire format of an armoured SSH signature, per OpenSSH's PROTOCOL.sshsig.
_SSHSIG_MAGIC = b"SSHSIG"
_SSHSIG_HEADER_LEN = len(_SSHSIG_MAGIC) + 4


def decode_ssh_signature(armoured: str, start: int) -> bytes | None:
    """Return the decoded SSHSIG blob from the block Git verifies."""
    if start == -1 or not armoured.startswith(SSH_SIG_HEADER, start):
        logger.debug("No SSH signature block found")
        return None

    end = armoured.find(SSH_SIG_FOOTER, start)
    if end == -1:
        logger.debug("SSH signature block incomplete")
        return None

    body = armoured[start + len(SSH_SIG_HEADER) : end]
    try:
        blob = base64.b64decode("".join(body.split()), validate=True)
    except (binascii.Error, ValueError) as e:
        logger.debug(f"SSH signature is not valid base64: {e}")
        return None

    if not blob.startswith(_SSHSIG_MAGIC):
        logger.debug("SSH signature missing the SSHSIG magic preamble")
        return None
    return blob
