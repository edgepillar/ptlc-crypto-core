"""Encode the NoM original ABI cases from the frozen public fixtures."""

import argparse
import hashlib
from pathlib import Path

from abi_vectors import canonical_legacy_wire, fixture


MAX_ORIGINAL_BYTES = 8192
FIELD_WIDTHS = (32, 32, 8, 32, 20, 65, 32, 33)


def record(valid, fields, original, length=None):
    assert tuple(map(len, fields)) == FIELD_WIDTHS
    assert len(original) <= MAX_ORIGINAL_BYTES
    if length is None:
        length = len(original)
    return (bytes([valid]) + b"".join(fields) + length.to_bytes(2, "big")
            + original.ljust(MAX_ORIGINAL_BYTES, b"\xa5"))


def flip(field):
    return field[:-1] + bytes([field[-1] ^ 1])


def leg_cases(leg, rows):
    base = next(row for row in rows if row["kind"] == "original")
    assert base["wire_sha256"] == leg["fixture_original_sha256"]
    assert base["block_hash"] == leg["hash"]
    wire = canonical_legacy_wire({**leg, "legacy_wire": leg["legacy_pre_signature"]})
    context = (
        int(leg["block"]["chain_id"], 10).to_bytes(8, "big"),
        bytes.fromhex(leg["entry_id"]),
        bytes.fromhex(leg["block"]["address_hex"]),
        wire,
        bytes.fromhex(leg["entry_key"]),
        bytes.fromhex(leg["adaptor_point"]),
    )
    selected_digest = bytes.fromhex(base["wire_sha256"])
    for row in rows:
        original = bytes.fromhex(row["wire_hex"])
        digest = bytes.fromhex(row["wire_sha256"])
        assert hashlib.sha256(original).digest() == digest
        block_hash = bytes.fromhex(row["block_hash"])
        valid = row["expected"] == "valid"
        yield record(valid, (digest, block_hash, *context), original)
        if valid and row["kind"] != "original":
            assert digest != selected_digest and row["block_hash"] == base["block_hash"]
            yield record(False, (selected_digest, block_hash, *context), original)

    original = bytes.fromhex(base["wire_hex"])
    fields = (selected_digest, bytes.fromhex(base["block_hash"]), *context)
    point = fields[7]
    for index, replacement in (
        (0, flip(fields[0])),
        (1, flip(fields[1])),
        (2, flip(fields[2])),
        (3, flip(fields[3])),
        (4, flip(fields[4])),
        (5, b"\x04" + wire[1:]),
        (5, flip(wire)),
        (6, b"\xff" * 32),
        (7, bytes([point[0] ^ 1]) + point[1:]),
    ):
        changed = fields[:index] + (replacement,) + fields[index + 1:]
        yield record(False, changed, original)

    for length in (0, len(original) - 1, MAX_ORIGINAL_BYTES + 1):
        yield record(False, fields, original, length)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signed_path")
    parser.add_argument("originals_path")
    parser.add_argument("output_path", type=Path)
    args = parser.parse_args()
    signed = fixture(args.signed_path, "0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496")["vectors"]
    originals = fixture(args.originals_path, "edcc3975e31a9bf51950de5ba969e41e5c1bb8dab34e2b7a6e4079640024c813")["cases"]
    cases = [
        case
        for leg in signed
        for case in leg_cases(leg, [row for row in originals if row["leg"] == leg["leg"]])
    ]
    assert len(cases) == 58 and sum(case[0] for case in cases) == 12
    with args.output_path.open("xb") as output:
        output.write(b"".join(cases))


if __name__ == "__main__":
    main()
