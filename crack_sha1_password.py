from __future__ import annotations

import argparse
import hashlib
import itertools
import time
from pathlib import Path


TARGET_SHA1 = "67ae1a64661ac8b4494666f58c4822408dd0a3e4"
DEFAULT_OUTPUT = Path(__file__).with_name("result_mtc3.txt")

# German keyboard physical keys from the challenge clue.
# Each tuple is (unshifted, shifted) on the same key.
KEY_OPTIONS = [
    ("Q", "q"),
    ("W", "w"),
    ("I", "i"),
    ("N", "n"),
    ("5", "%"),
    ("8", "("),
    ("0", "="),
    ("+", "*"),
]


def sha1_hex(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def crack_password(target_hash: str) -> tuple[str, int, float]:
    start = time.perf_counter()
    checked = 0
    option_count = len(KEY_OPTIONS)

    for order in itertools.permutations(KEY_OPTIONS):
        for mask in range(1 << option_count):
            candidate = "".join(pair[(mask >> index) & 1] for index, pair in enumerate(order))
            checked += 1
            if sha1_hex(candidate) == target_hash:
                elapsed = time.perf_counter() - start
                return candidate, checked, elapsed

    elapsed = time.perf_counter() - start
    raise RuntimeError(f"password not found after checking {checked} candidates in {elapsed:.6f}s")


def main() -> None:
    parser = argparse.ArgumentParser(description="Crack the MTC3 SHA1-hashed password challenge.")
    parser.add_argument("--hash", default=TARGET_SHA1, help="target SHA1 hash")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="where to write the result")
    args = parser.parse_args()

    password, checked, elapsed = crack_password(args.hash.lower())
    result = (
        "MTC3 Cracking SHA1-Hashed Passwords result\n"
        f"target_sha1: {args.hash.lower()}\n"
        f"password: {password}\n"
        f"sha1(password): {sha1_hex(password)}\n"
        f"checked_candidates: {checked}\n"
        f"elapsed_seconds: {elapsed:.6f}\n"
    )
    args.output.write_text(result, encoding="utf-8")
    print(result, end="")
    print(f"result file: {args.output}")


if __name__ == "__main__":
    main()
