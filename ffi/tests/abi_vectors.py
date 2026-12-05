"""Encode the C ABI conformance cases from the frozen public fixtures."""

import argparse
import hashlib
import json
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

def canonical_legacy_wire(row):
    signature = bytes.fromhex(row["legacy_wire"])
    nonce = canonical_public_nonce(signature[:33], bytes.fromhex(row["adaptor_point"]))
    assert nonce[1:] == bytes.fromhex(row["completed_signature"])[:32]
    return nonce + signature[33:]


def vector_bytes(v1, legacy):
    assert (len(v1), len(legacy)) == (6, 2)
    positives = [case(1, 0, input_bytes(row, bytes.fromhex(row["wire"]))) for row in v1]
    for row in legacy:
        signature = bytes.fromhex(row["legacy_wire"])
        positives.append(case(2, 0, input_bytes(row, signature), canonical_legacy_wire(row)))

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


def completion_cases(v1, legacy):
    def completion(row):
        return bytes.fromhex(row["completed_signature"])

    def record(status, request, signature):
        assert len(signature) == 64
        return case(3, status, request, signature + b"\0")

    def v1_request(row):
        return input_bytes(row, bytes.fromhex(row["wire"]))

    positives = [record(0, v1_request(row), completion(row)) for row in v1]
    positives.extend(record(0, input_bytes(row, canonical_legacy_wire(row)), completion(row)) for row in legacy)

    request = v1_request(v1[0])
    signature = completion(v1[0])
    negatives = [
        record(1, b"\x04" + request[1:], signature),
        record(1, request[:65] + bytes([255]) * 32 + request[97:], signature),
        record(1, request[:97] + b"\x04" + request[98:], signature),
        record(2, request[:97] + bytes([request[97] ^ 1]) + request[98:], signature),
        record(2, request[:130] + bytes([request[130] ^ 1]) + request[131:], signature),
        record(3, request, signature[:-1] + bytes([signature[-1] ^ 1])),
        record(3, request, signature[:32] + bytes([255]) * 32),
        record(4, request, bytes([255]) * 32 + signature[32:]),
    ]

    pair = {row["id"]: row for row in v1}
    even = pair["adaptor-parity-even"]
    odd = pair["adaptor-parity-odd"]
    assert even["public_key"] == odd["public_key"] and even["message"] == odd["message"]
    assert completion(even)[:32] != completion(odd)[:32]
    negatives.extend(
        record(4, v1_request(row), completion(other)) for row, other in ((even, odd), (odd, even))
    )
    assert (len(positives), len(negatives)) == (8, 10)
    return b"".join(positives + negatives)


def spec_refusal_cases(v1):
    positives = {row["id"]: row for row in v1["positive"]}
    first = v1["positive"][0]
    malformed_wires, wrong_nonces = [], []
    for row in v1["negative"]:
        if row["check"] == "wire" and row["error"] in {"prefix", "point", "scalar"}:
            malformed_wires.append(case(1, 1, input_bytes(first, bytes.fromhex(row["value"]))))
        if row["check"] == "completion" and row["error"] == "nonce_mismatch":
            base = positives[row["base"]]
            signature = bytes.fromhex(row["value"])
            assert len(signature) == 64
            wrong_nonces.append(case(3, 4, input_bytes(base, bytes.fromhex(base["wire"])), signature + b"\0"))
    assert (len(malformed_wires), len(wrong_nonces)) == (6, 1)
    return b"".join(malformed_wires + wrong_nonces)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--with-completions", action="store_true")
    modes.add_argument("--spec-refusals", action="store_true")
    parser.add_argument("v1_path")
    parser.add_argument("legacy_path")
    parser.add_argument("output_path", type=Path)
    args = parser.parse_args()
    v1 = fixture(args.v1_path, "0ddc0af8c63b21973db6f75f37944d5ba1f87d6b2662e8ce8d979a898bc93571")
    if args.spec_refusals:
        data = spec_refusal_cases(v1)
    else:
        legacy = fixture(args.legacy_path, "21fab5388fe1bcf125ecac18282f1a6d7fcc7d9710cc678f1cfbac4ce45db1e3")["vectors"]
        data = vector_bytes(v1["positive"], legacy)
        if args.with_completions:
            data += completion_cases(v1["positive"], legacy)
    with args.output_path.open("xb") as output:
        output.write(data)


if __name__ == "__main__":
    main()
