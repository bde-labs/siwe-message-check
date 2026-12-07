from __future__ import annotations

_MASK = (1 << 64) - 1
_RC = (0x1,0x8082,0x800000000000808a,0x8000000080008000,0x808b,0x80000001,0x8000000080008081,0x8000000000008009,0x8a,0x88,0x80008009,0x8000000a,0x8000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,0x80000001,0x8000000080008008)
_ROT = ((0,36,3,41,18),(1,44,10,45,2),(62,6,43,15,61),(28,55,25,21,56),(27,20,39,8,14))

def _permute(a: list[int]) -> None:
    for rc in _RC:
        c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
        d = [c[(x-1)%5] ^ ((c[(x+1)%5] << 1 | c[(x+1)%5] >> 63) & _MASK) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x+5*y] ^= d[x]
        b = [0]*25
        for x in range(5):
            for y in range(5):
                v, n = a[x+5*y], _ROT[x][y]
                b[y+5*((2*x+3*y)%5)] = ((v << n) | (v >> (64-n))) & _MASK
        for x in range(5):
            for y in range(5):
                a[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y])
        a[0] ^= rc

def keccak256(data: bytes) -> bytes:
    padded = bytearray(data)
    padded.append(1)
    padded.extend(b'\0' * (-len(padded) % 136))
    padded[-1] |= 0x80
    a = [0]*25
    for i in range(0, len(padded), 136):
        for j in range(17):
            a[j] ^= int.from_bytes(padded[i+8*j:i+8*j+8], 'little')
        _permute(a)
    return b''.join(v.to_bytes(8, 'little') for v in a)[:32]

def eip55_checksum(address: str) -> str:
    s = address[2:].lower()
    h = keccak256(s.encode('ascii')).hex()
    return '0x' + ''.join(c.upper() if int(h[i],16) >= 8 else c for i,c in enumerate(s))

def erc191_digest(raw_bytes: bytes) -> tuple[int, int, str]:
    preimage = b'\x19Ethereum Signed Message:\n' + str(len(raw_bytes)).encode('ascii') + raw_bytes
    return len(raw_bytes), len(preimage), '0x' + keccak256(preimage).hex()
