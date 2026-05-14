from __future__ import annotations

import argparse
import base64
import itertools
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path


DATA_URL = "https://cryptopals.com/static/challenge-data/6.txt"
DEFAULT_INPUT = Path(__file__).with_name("challenge6.txt")
DEFAULT_OUTPUT = Path(__file__).with_name("result_challenge6.txt")


LETTER_FREQ = {
    ord("a"): 8.167,
    ord("b"): 1.492,
    ord("c"): 2.782,
    ord("d"): 4.253,
    ord("e"): 12.702,
    ord("f"): 2.228,
    ord("g"): 2.015,
    ord("h"): 6.094,
    ord("i"): 6.966,
    ord("j"): 0.153,
    ord("k"): 0.772,
    ord("l"): 4.025,
    ord("m"): 2.406,
    ord("n"): 6.749,
    ord("o"): 7.507,
    ord("p"): 1.929,
    ord("q"): 0.095,
    ord("r"): 5.987,
    ord("s"): 6.327,
    ord("t"): 9.056,
    ord("u"): 2.758,
    ord("v"): 0.978,
    ord("w"): 2.360,
    ord("x"): 0.150,
    ord("y"): 1.974,
    ord("z"): 0.074,
}


@dataclass(frozen=True)
class CrackResult:
    key_size: int
    key: bytes
    plaintext: bytes
    score: float


def hamming_distance(left: bytes, right: bytes) -> int:
    if len(left) != len(right):
        raise ValueError("hamming_distance requires equal-length byte strings")
    return sum((a ^ b).bit_count() for a, b in zip(left, right))


def repeating_key_xor(data: bytes, key: bytes) -> bytes:
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))


def english_score(data: bytes) -> float:
    score = 0.0
    for byte in data:
        lower = byte | 0x20
        if lower in LETTER_FREQ:
            score += LETTER_FREQ[lower]
        elif byte == 0x20:
            score += 13.0
        elif byte in b"\n\r\t":
            score += 0.5
        elif byte in b"',.;:!?-()\"":
            score += 0.2
        elif 48 <= byte <= 57:
            score += 0.1
        elif 32 <= byte <= 126:
            score -= 1.0
        else:
            score -= 20.0
    return score


def normalized_key_size_score(ciphertext: bytes, key_size: int, block_count: int = 8) -> float:
    blocks = [
        ciphertext[index : index + key_size]
        for index in range(0, key_size * block_count, key_size)
    ]
    blocks = [block for block in blocks if len(block) == key_size]
    if len(blocks) < 2:
        return float("inf")

    distances = [
        hamming_distance(left, right) / key_size
        for left, right in itertools.combinations(blocks, 2)
    ]
    return sum(distances) / len(distances)


def recover_single_byte_xor_key(block: bytes) -> int:
    return max(
        range(256),
        key=lambda key_byte: english_score(bytes(byte ^ key_byte for byte in block)),
    )


def recover_key_for_size(ciphertext: bytes, key_size: int) -> bytes:
    key = bytearray()
    for offset in range(key_size):
        transposed_block = ciphertext[offset::key_size]
        key.append(recover_single_byte_xor_key(transposed_block))
    return bytes(key)


def break_repeating_key_xor(ciphertext: bytes, min_key_size: int = 2, max_key_size: int = 40) -> CrackResult:
    ranked_sizes = sorted(
        range(min_key_size, max_key_size + 1),
        key=lambda size: normalized_key_size_score(ciphertext, size),
    )[:10]

    best_result: CrackResult | None = None
    for key_size in ranked_sizes:
        key = recover_key_for_size(ciphertext, key_size)
        plaintext = repeating_key_xor(ciphertext, key)
        score = english_score(plaintext)
        result = CrackResult(key_size=key_size, key=key, plaintext=plaintext, score=score)
        if best_result is None or result.score > best_result.score:
            best_result = result

    if best_result is None:
        raise RuntimeError("failed to recover a key")
    return best_result


def load_ciphertext(path: Path, download: bool) -> bytes:
    if not path.exists():
        if not download:
            raise FileNotFoundError(f"{path} does not exist; rerun with --download")
        urllib.request.urlretrieve(DATA_URL, path)

    encoded = "".join(path.read_text(encoding="utf-8").split())
    return base64.b64decode(encoded)


def write_result(path: Path, result: CrackResult, elapsed: float) -> None:
    plaintext = result.plaintext.decode("utf-8", errors="replace")
    content = (
        f"Cryptopals Set 1 Challenge 6 result\n"
        f"key_size: {result.key_size}\n"
        f"key: {result.key.decode('utf-8', errors='replace')}\n"
        f"elapsed_seconds: {elapsed:.6f}\n\n"
        f"plaintext:\n{plaintext}\n"
    )
    path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Break Cryptopals repeating-key XOR challenge 6.")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="base64 ciphertext file")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="where to write the full result")
    parser.add_argument("--download", action="store_true", help="download challenge6.txt if it is missing")
    args = parser.parse_args()

    assert hamming_distance(b"this is a test", b"wokka wokka!!!") == 37

    start = time.perf_counter()
    ciphertext = load_ciphertext(args.input, args.download)
    result = break_repeating_key_xor(ciphertext)
    elapsed = time.perf_counter() - start

    write_result(args.output, result, elapsed)
    print("Cryptopals Set 1 Challenge 6")
    print(f"key_size: {result.key_size}")
    print(f"key: {result.key.decode('utf-8', errors='replace')}")
    print(f"elapsed_seconds: {elapsed:.6f}")
    print(f"full plaintext written to: {args.output}")
    print()
    print(result.plaintext.decode("utf-8", errors="replace")[:600])


if __name__ == "__main__":
    main()
