# External Reference Provenance

Status: v0.3.5 complete pre-implementation external-authority inventory

These non-RFC sources are required for first-party cryptography, PKI, or
legacy-protocol research. They default to local-only under
references/local/ and are gitignored until a document-specific redistribution
review approves tracking. Recording a URL does not grant a license. Exact
official NIST and ITU URLs are allowlisted in `LOCAL_SOURCES`, and their
inspected local bytes are pinned by `LOCAL_SHA256SUMS`.

| Source | Purpose | Repository policy |
| --- | --- | --- |
| NIST FIPS 180-4 | SHA-2 | downloaded local-only; NIST has announced a future revision |
| NIST FIPS 202 | SHA-3 and SHAKE | downloaded local-only; the 2015 final remains current while NIST's announced update is unresolved |
| NIST FIPS 197-upd1 | AES | local-only PDF; track derived test vectors with provenance only |
| NIST SP 800-38D | GCM/GHASH | downloaded local-only; NIST has announced a future revision |
| NIST CAVP GCM test vectors (CAVS 14.0) | AES-GCM seal and open, including authentication failures | original ZIP local-only; [hash, replay and exclusions](../docs/assurance/aes-gcm-development.md) |
| NIST FIPS 186-5 and SP 800-186 | ECDSA/RSA and curve parameters | downloaded local-only; errata must be checked before use |
| NIST SP 800-56A Rev. 3 | ECC key establishment | downloaded local-only |
| NIST SP 800-90A Rev. 1 | entropy-provider/DRBG review | downloaded local-only; platform RNG remains caller-provided |
| NIST SP 800-107 Rev. 1 | hash usage and strength | downloaded local-only |
| FIPS 140-3, ISO/IEC 19790:2012, and ISO/IEC 24759:2017 | module requirements and test assertions | FIPS local-only; ISO documents local-only licensed inputs with independently recorded provenance |
| NIST SP 800-140 and SP 800-140A through 140F | CMVP derived tests, documentation, security policy, approved functions, SSP establishment, authentication, and non-invasive guidance | local-only dated submission baseline; recheck online supplemental lists |
| Current FIPS 140-3 CMVP Management Manual, Implementation Guidance, RFG and CMVP resolutions | validation process and current interpretations | mutable official sources require retrieval timestamps, hashes, change review, and a pinned submission baseline |
| NIST SP 800-90B and SP 800-90C | entropy sources, health tests, and RBG constructions | downloaded and checksum-pinned local-only; bind exact editions and errata to ESV and module evidence |
| CMVP ESVTS guidance and production evidence | SP 800-90B entropy and SP 800-90C RBG validation | record dated protocol, tool, environment, validation identifiers, and caveats; demo results never support a claim |
| NIST SP 800-52 Rev. 2 and successors | approved TLS deployment profile | local-only; the 2026 revision process and final successor must be reviewed before profile freeze |
| NIST SP 800-131A Rev. 2, SP 800-133 Rev. 2, and SP 800-56C Rev. 2 | transitions, key generation, and key derivation | local-only; current CMVP supplemental lists govern approval |
| NIST FIPS 203 and SP 800-227 | ML-KEM and KEM use | downloaded and checksum-pinned local-only; errata, CMVP approval, and final TLS group standards remain separate gates |
| NIST CAVP FIPS 202 bit-oriented archives | SHA-3/SHAKE arbitrary-bit messages and SHAKE arbitrary-bit output | official `sha-3bittestvectors.zip` (`339454bb4b96e299fefcad403797523f1952462a28d2418c108aea30263643ae`) and `shakebittestvectors.zip` (`69338cb9cfb1e39b91f54f34bbb82a5d3b0403eb5d77213a669fafed87efebb4`) remain local-only; `scripts/sha3/import-nist-bit-vectors.py` safely imports 76 reviewable records into `crates/brynja-hash-sha3/tests/vectors/nist-bit-selected.txt`; vectors support correctness testing and do not replace CAVP or FIPS validation |
| ITU-T X.680 (02/2021) | ASN.1 notation and universal tags | English PDF pinned local-only; see the [DER inventory](../assurance/der-foundation/README.md) for retrieval and rights. Not the source for DER wire rules. |
| ITU-T X.690 (02/2021) and Erratum 1 (09/2021) | ASN.1 BER/CER/DER | downloaded local-only from the current in-force ITU publication; the erratum is mandatory |
| RISC-V Scalar Cryptography 1.0.1 and Vector Cryptography 1.0 | SHA-256 and future ISA acceleration | official CC-BY-4.0 publications downloaded and checksum-pinned local-only; scalar Zknh is consumed at v0.22.2, while vector crypto remains unimplemented |
| ITU-T X.509 | certificate model | local-only licensed standard; RFC 5280 drives Internet PKI |
| TLS 1.0, TLS 1.1, and legacy SSL 3.0 RFC publications | brynja-legacy-tls10, brynja-legacy-tls11, and brynja-legacy-ssl3 baselines | tracked under `rfc/` as RFC 2246, RFC 4346, and RFC 6101; current prohibition documents remain mandatory context |
| Original SSL 3.0 specification | legacy brynja-legacy-ssl3 provenance comparison | local-only pending provenance/rights review; compare with RFC 6101 before implementation |
| SSL 2.0 specification | legacy brynja-legacy-ssl2 research | local-only pending provenance/rights review |
| SSL 1.0 surviving material | brynja-research-ssl1 only | local-only, provenance and authenticity required |
| WAP WTLS specifications | legacy brynja-legacy-wtls research | local-only pending rights review |
| PCT and SNP specifications | legacy research | local-only pending rights review |

Legacy and licensed standards still require URLs, hashes, retrieval dates,
versions, and rights decisions before an implementation milestone consumes
them. Unverified web mirrors are never normative.
