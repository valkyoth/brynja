# v0.33.0 — Fixed-width prime-field foundation (in development)

The first concrete field is GF(2^255 − 19), the prime specified in
[RFC 7748 §4.1](../rfc/rfc7748.txt). The unpublished `brynja-math-prime-field`
leaf depends only on `brynja-core`. There is no runtime modulus, RSA-limb
dependency or façade export. Canonical import is strict; it is deliberately
not RFC 7748's permissive wire decoder. This work does not implement X25519.

For canonical inputs the byte-wise sum is at most 2p−2, below 2^256;
one conditional subtraction suffices. After a borrowed subtraction the
wrapped result plus p modulo 2^256 is canonical. Portable multiply and
512-bit reduction use the same bit recurrence, accumulating the consumed
prefix times the field operand (or one) modulo p. This is a correctness
baseline, not a high-performance or timing-qualified implementation.

Run `python3 scripts/cryptography/check-prime-field.py` for the
independent Python integer fixture, debug and release tests on Rust
1.90.0 and 1.100.0, and bare-metal Cortex-M compilation. The fixture
covers canonical boundaries, carries and borrows, an all-ones wide
integer, p², and deterministic dense operands.

Still open: bounded proof and its exact claim, packaged consumption,
five-platform evidence and release review. No field inversion, square
root, scalar, point, secret-key or acceleration claim.
