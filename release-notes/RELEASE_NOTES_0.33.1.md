# v0.33.1 — Prime-field inversion, square roots and scalar primitives (in development)

The unpublished field leaf now provides conditional negation and inversion
modulo 2^255 − 19. Inversion uses a fixed addition chain for p − 2;
zero returns no inverse. These are public-input APIs, not timing-qualified
operations for private keys.

The field tests compare inverses with Python's integer modular inverse and
check multiplication back to one. The existing field proofs cover canonical
import, addition, subtraction and one-byte accumulation, not inversion.

The full-check compiler advances to Rust 1.100.1; the MSRV remains 1.90.0.
Historical platform observations retain their original compilers.
The opt-in sanitization adapter now selects exactly 2.2.1, with no features
or transitive runtime packages. See the [admission review](../docs/sanitization-admission-review.md).

The [legacy SHA-1/MD5 consumer replay](../assurance/legacy-hash-public-api/current/README.md)
records current results separately from the original v0.24.20 checksums.

Still open: square roots and nonsquare rejection, scalar representation and
reduction, batch and exceptional-input policy, and their proof, differential,
package and platform evidence. There is no curve API or registry publication.
