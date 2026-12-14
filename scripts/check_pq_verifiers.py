"""Compare the opt-in Rust PQVERIFY transcript with independent verifiers."""

import argparse
import ctypes as c
import hashlib
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

SCHEMES = {
    1: (b"ML-DSA-44", 1312, 2420),
    2: (b"SLH_DSA_PURE_SHA2_128S", 32, 7856),
    3: (b"Falcon-padded-512", 897, 666),
}

DRAFT_CORPUS_SHA256 = "4f9665c86566b8bf224225506198cdca03b7cf02f15d356e6bcc9e346181489d"


def falcon(key: bytes, message: bytes, signature: bytes) -> bool:
    """Falcon v1.2, algorithms 3, 16 and 18, using schoolbook multiplication."""
    if key[0] != 9 or signature[0] != 0x39:
        return False
    n, q = 512, 12289
    encoded = int.from_bytes(key[1:], "big")
    h = [(encoded >> (14 * i)) & 0x3FFF for i in reversed(range(n))]
    if max(h) >= q:
        return False
    bits = iter(f"{int.from_bytes(signature[41:], 'big'):05000b}")
    s2: list[int] = []
    for _ in range(n):
        sign = next(bits, None)
        magnitude = 0
        for _ in range(7):
            bit = next(bits, None)
            if bit is None:
                return False
            magnitude = 2 * magnitude + int(bit)
        while next(bits, None) != "1":
            magnitude += 128
            if magnitude > 2047:
                return False
        if sign == "1" and magnitude == 0:
            return False
        s2.append(-magnitude if sign == "1" else magnitude)
    if "1" in bits:
        return False
    xof = hashlib.shake_256(signature[1:41] + message)
    stream = xof.digest(2 * n)
    point: list[int] = []
    pos = 0
    while len(point) < n:
        if pos == len(stream):
            stream = xof.digest(2 * pos)
        word = int.from_bytes(stream[pos : pos + 2], "big")
        pos += 2
        if word < 5 * q:
            point.append(word % q)
    product = [0] * (2 * n)
    for i, coefficient in enumerate(s2):
        for j, public in enumerate(h):
            product[i + j] += coefficient * public
    norm = sum(v * v for v in s2)
    for i, value in enumerate(point):
        s1 = (value - product[i] + product[i + n] + q // 2) % q - q // 2
        norm += s1 * s1
    return norm <= 34_034_726


def independent(scheme: int, key: bytes, message: bytes, signature: bytes) -> bool:
    if scheme == 3:
        return falcon(key, message, signature)
    prefix = {
        1: "30820532300b06096086480165030403110382052100",
        2: "3030300b0609608648016503040314032100",
    }
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "key").write_bytes(bytes.fromhex(prefix[scheme]) + key)
        (work / "sig").write_bytes(signature)
        (work / "msg").write_bytes(message)
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                "key",
                "-sigfile",
                "sig",
                "-in",
                "msg",
            ],
            capture_output=True,
            cwd=work,
            timeout=5,
            check=False,
        )
    if (
        result.returncode == 1
        and all(
            b":provider signature failure:" in line
            for line in result.stderr.splitlines()
        )
        and result.stdout.strip() == b"Signature Verification Failure"
    ):
        return False
    result.check_returncode()
    return True


def load_oqs(path: Path) -> c.CDLL:
    lib = c.CDLL(str(path.resolve(strict=True)))
    lib.OQS_version.restype = c.c_char_p
    if lib.OQS_version() != b"0.16.0":
        raise ValueError("the draft reference requires liboqs 0.16.0")
    lib.OQS_init.restype = lib.OQS_destroy.restype = None
    lib.OQS_SIG_new.argtypes = [c.c_char_p]
    lib.OQS_SIG_new.restype = c.c_void_p
    lib.OQS_SIG_free.argtypes = [c.c_void_p]
    lib.OQS_SIG_free.restype = None
    lib.OQS_SIG_verify.argtypes = [
        c.c_void_p,
        c.c_char_p,
        c.c_size_t,
        c.c_char_p,
        c.c_size_t,
        c.c_char_p,
    ]
    lib.OQS_SIG_verify.restype = c.c_int
    lib.OQS_init()
    return lib


def oqs_verify(
    lib: c.CDLL, scheme: int, key: bytes, message: bytes, signature: bytes
) -> bool:
    name, _, _ = SCHEMES[scheme]
    verifier = lib.OQS_SIG_new(name)
    if not verifier:
        raise ValueError(f"liboqs does not support {name!r}")
    try:
        result = lib.OQS_SIG_verify(
            verifier, message, len(message), signature, len(signature), key
        )
        if result not in (-1, 0):
            raise RuntimeError(f"liboqs verification error {result}")
        return result == 0
    finally:
        lib.OQS_SIG_free(verifier)


def compare(lib: c.CDLL | None) -> None:
    fingerprints: set[bytes] = set()
    for line in sys.stdin:
        if not line.startswith("PQVERIFY "):
            continue
        _, label, version, pk, msg, sig, verdict = line.split()
        scheme = int(version)
        _, key_size, sig_size = SCHEMES[scheme]
        key, message, signature = map(bytes.fromhex, (pk, msg, sig))
        if (len(key), len(message), len(signature)) != (key_size, 32, sig_size):
            raise ValueError(f"{label}: invalid raw verifier input lengths")
        if len(fingerprints) == 60:
            raise ValueError(f"{label}: extra verification case")
        row = hashlib.sha256(f"{label} {scheme} {verdict} ".encode("ascii"))
        row.update(key)
        row.update(message)
        row.update(signature)
        fingerprint = row.digest()
        if fingerprint in fingerprints:
            raise ValueError(f"{label}: duplicate verification case")
        fingerprints.add(fingerprint)
        expected = (
            independent(scheme, key, message, signature)
            if lib is None
            else oqs_verify(lib, scheme, key, message, signature)
        )
        if verdict != str(int(expected)):
            raise ValueError(f"{label}: Rust {verdict}, reference {int(expected)}")
    corpus = hashlib.sha256(b"".join(sorted(fingerprints))).hexdigest()
    if corpus != DRAFT_CORPUS_SHA256:
        raise ValueError(f"incomplete or unexpected verification corpus: {corpus}")
    for name, _, _ in SCHEMES.values():
        print(f"{name.decode()}: 2 accepts and 18 rejects agree")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--liboqs", type=Path, help="path to a trusted liboqs 0.16.0 shared library"
    )
    args = parser.parse_args()
    lib = load_oqs(args.liboqs) if args.liboqs else None
    try:
        compare(lib)
    finally:
        if lib is not None:
            lib.OQS_destroy()


if __name__ == "__main__":
    main()
