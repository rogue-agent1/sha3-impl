#!/usr/bin/env python3
"""sha3_impl - SHA-3 (Keccak) hash implementation from scratch."""
import sys

RC = [
    0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
    0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
    0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
    0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
    0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
    0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008,
]
ROT = [
    [0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]
]
MASK = (1 << 64) - 1

def rot64(x, n):
    return ((x << n) | (x >> (64-n))) & MASK

def keccak_f(state):
    A = [[state[5*x+y] for y in range(5)] for x in range(5)]
    for rc in RC:
        C = [A[x][0]^A[x][1]^A[x][2]^A[x][3]^A[x][4] for x in range(5)]
        D = [C[(x-1)%5]^rot64(C[(x+1)%5],1) for x in range(5)]
        A = [[(A[x][y]^D[x]) for y in range(5)] for x in range(5)]
        B = [[0]*5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2*x+3*y)%5] = rot64(A[x][y], ROT[x][y])
        A = [[(B[x][y]^((~B[(x+1)%5][y])&B[(x+2)%5][y]))&MASK for y in range(5)] for x in range(5)]
        A[0][0] ^= rc
    return [A[x][y] for x in range(5) for y in range(5)]

def sha3_256(msg):
    rate = 136; capacity = 64; output_len = 32
    msg = bytearray(msg)
    msg.append(0x06)
    while len(msg) % rate != (rate - 1):
        msg.append(0)
    msg.append(0x80)
    state = [0]*25
    for i in range(0, len(msg), rate):
        block = msg[i:i+rate]
        for j in range(0, len(block), 8):
            idx = j // 8
            if idx < 25:
                val = int.from_bytes(block[j:j+8].ljust(8, b'\x00'), 'little')
                state[idx] ^= val
        state = keccak_f(state)
    output = b''
    for i in range(output_len // 8):
        output += state[i].to_bytes(8, 'little')
    return output[:output_len]

def main():
    print("SHA-3 (Keccak) demo\n")
    tests = [b"", b"abc", b"hello world"]
    for msg in tests:
        h = sha3_256(msg)
        print(f"  SHA3-256({msg!r}) = {h.hex()}")
    # Known test vector
    abc_expected = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    abc_got = sha3_256(b"abc").hex()
    print(f"\n  abc match: {'✓' if abc_got == abc_expected else '✗ got ' + abc_got}")

if __name__ == "__main__":
    main()
