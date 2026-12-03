"""Encode the C ABI conformance cases from the frozen public fixtures."""

import hashlib
import json
import sys
from pathlib import Path


FIELD = (1 << 256) - (1 << 32) - 977


def public_point(encoded):
    assert len(encoded) == 33 and encoded[0] in (2, 3)
    x = int.from_bytes(encoded[1:], "big")
    assert x < FIELD
    rhs = (x**3 + 7) % FIELD
    y = pow(rhs, (FIELD + 1) // 4, FIELD)
    assert y * y % FIELD == rhs
    return x, y if y % 2 == encoded[0] % 2 else FIELD - y


def canonical_public_nonce(legacy_nonce, adaptor_point):
    # These frozen public test points have distinct x coordinates.
    x1, y1 = public_point(legacy_nonce)
    x2, y2 = public_point(adaptor_point)
    assert x1 != x2
    slope = (y2 - y1) * pow(x2 - x1, -1, FIELD) % FIELD
    x = (slope**2 - x1 - x2) % FIELD
    y = (slope * (x1 - x) - y1) % FIELD
    return bytes([2 + y % 2]) + x.to_bytes(32, "big")


def fixture(path, digest):
    raw = Path(path).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == digest
    return json.loads(raw)


def case(operation, status, request, expected=bytes(65)):
    assert len(request) == 162 and len(expected) == 65
    return bytes([operation, status]) + request + expected


def input_bytes(row, signature):
    return signature + b"".join(
        bytes.fromhex(row[name]) for name in ("public_key", "adaptor_point", "message")
    )


def vector_bytes(v1, legacy):
    assert (len(v1), len(legacy)) == (6, 2)
    positives = [case(1, 0, input_bytes(row, bytes.fromhex(row["wire"]))) for row in v1]
    for row in legacy:
        signature = bytes.fromhex(row["legacy_wire"])
        nonce = canonical_public_nonce(signature[:33], bytes.fromhex(row["adaptor_point"]))
        assert nonce[1:] == bytes.fromhex(row["completed_signature"])[:32]
        positives.append(case(2, 0, input_bytes(row, signature), nonce + signature[33:]))

    negatives = []
    for operation, row, field in ((1, v1[0], "wire"), (2, legacy[0], "legacy_wire")):
        valid = input_bytes(row, bytes.fromhex(row[field]))
        mutations = (
            (130, bytes([valid[130] ^ 1]), 2),
            (97, bytes([valid[97] ^ 1]), 2),
            (97, b"\x04", 1),
            (65, bytes([255]) * 32, 1),
            (33, bytes(32), 1),
        )
        for start, replacement, status in mutations:
            invalid = valid[:start] + replacement + valid[start + len(replacement):]
            negatives.append(case(operation, status, invalid))
    return b"".join(positives + negatives)


def main():
    _, v1_path, legacy_path, output_path = sys.argv
    v1 = fixture(v1_path, "0ddc0af8c63b21973db6f75f37944d5ba1f87d6b2662e8ce8d979a898bc93571")
    legacy = fixture(legacy_path, "21fab5388fe1bcf125ecac18282f1a6d7fcc7d9710cc678f1cfbac4ce45db1e3")
    data = vector_bytes(v1["positive"], legacy["vectors"])
    with Path(output_path).open("xb") as output:
        output.write(data)


if __name__ == "__main__":
    main()
