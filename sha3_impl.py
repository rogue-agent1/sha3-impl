#!/usr/bin/env python3
"""SHA-3 hash function family wrapper."""
import hashlib

def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()

def sha3_512(data: bytes) -> bytes:
    return hashlib.sha3_512(data).digest()

def shake128(data: bytes, length: int = 32) -> bytes:
    return hashlib.shake_128(data).digest(length)

def shake256(data: bytes, length: int = 32) -> bytes:
    return hashlib.shake_256(data).digest(length)

def hash_file(path: str, algo: str = "sha3_256", chunk_size: int = 8192) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: sha3_impl.py <text> [256|512|shake128|shake256]"); sys.exit(1)
    data = sys.argv[1].encode()
    algo = sys.argv[2] if len(sys.argv) > 2 else "256"
    funcs = {"256": sha3_256, "512": sha3_512, "shake128": shake128, "shake256": shake256}
    print(funcs.get(algo, sha3_256)(data).hex())

def test():
    d = b"hello"
    h256 = sha3_256(d)
    assert len(h256) == 32
    h512 = sha3_512(d)
    assert len(h512) == 64
    s128 = shake128(d, 16)
    assert len(s128) == 16
    s256 = shake256(d, 64)
    assert len(s256) == 64
    # Deterministic
    assert sha3_256(d) == sha3_256(d)
    # Different inputs
    assert sha3_256(b"a") != sha3_256(b"b")
    print("  sha3_impl: ALL TESTS PASSED")
