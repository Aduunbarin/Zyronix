"""Independent BLS12-381 Poseidon parameters and sponge, written from the Poseidon paper.

Standard library only. It shares no code or constants with the Rust prover, so agreement
on public commitments and evidence checks the prover's parameters, domains and packing.
It does not establish the security of the parameter choice.
"""
from functools import lru_cache

P = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
WIDTH, RATE, FULL, PARTIAL, ALPHA = 3, 2, 8, 57, 5


def _grain():
    """Appendix F self-shrinking generator: prime field, x^alpha S-box, then the instance sizes."""
    seed = "01" + "0000" + f"{P.bit_length():012b}{WIDTH:012b}{FULL:010b}{PARTIAL:010b}" + "1" * 30
    state = [int(bit) for bit in seed]

    def step():
        bit = state[62] ^ state[51] ^ state[38] ^ state[23] ^ state[13] ^ state[0]
        state.append(bit)
        del state[0]
        return bit

    for _ in range(160):
        step()
    while True:
        keep, bit = step(), step()
        if keep:
            yield bit


@lru_cache(maxsize=1)
def parameters():
    """(round constants, MDS matrix). Raises if the matrix is not a valid Cauchy matrix."""
    stream = _grain()

    def integer():
        value = 0
        for _ in range(P.bit_length()):
            value = value << 1 | next(stream)
        return value

    def canonical():
        while (value := integer()) >= P:
            pass
        return value

    constants = [[canonical() for _ in range(WIDTH)] for _ in range(FULL + PARTIAL)]
    points = [integer() % P for _ in range(2 * WIDTH)]
    xs, ys = points[:WIDTH], points[WIDTH:]
    # Distinct x, distinct y and no x + y = 0 make every square submatrix invertible.
    if len(set(xs)) < WIDTH or len(set(ys)) < WIDTH or any((x + y) % P == 0 for x in xs for y in ys):
        raise ValueError("invalid Cauchy points")
    return constants, [[pow(x + y, -1, P) for y in ys] for x in xs]


def permute(state):
    constants, matrix = parameters()
    for index, row in enumerate(constants):
        state = [(value + c) % P for value, c in zip(state, row)]
        full = index < FULL // 2 or index >= FULL // 2 + PARTIAL
        state = [pow(value, ALPHA, P) if full or i == 0 else value for i, value in enumerate(state)]
        state = [sum(m * value for m, value in zip(line, state)) % P for line in matrix]
    return state


def hash_fields(domain, values):
    """One squeezed element. The capacity element comes first and every length is fixed by its domain."""
    items = [domain, *values]
    if any(type(item) is not int or not 0 <= item < P for item in items):
        raise ValueError("expected canonical field elements")
    state = [0] * WIDTH
    for start in range(0, len(items), RATE):
        if start:
            state = permute(state)
        for offset, item in enumerate(items[start:start + RATE], WIDTH - RATE):
            state[offset] = (state[offset] + item) % P
    return permute(state)[WIDTH - RATE]


def pack(values):
    """Little-endian packing of at most 31 bytes into one element."""
    raw = bytes(values)
    if len(raw) > 31:
        raise ValueError("too many bytes for one field element")
    return int.from_bytes(raw, "little")
