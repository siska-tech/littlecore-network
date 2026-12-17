# NIST CAVP HMAC_DRBG test vectors (SHA-256 subset)

Source: NIST Cryptographic Algorithm Validation Program, DRBG test vectors
(`drbgtestvectors.zip`, downloaded 2026-12-13 from csrc.nist.gov,
SHA-256 `5f7e5658ebd5b4e6785a7b12fa32333511d2acc2f2d9c5ae1ffa16b699377769`).
NIST test vectors are a work of the U.S. Government and not subject to
copyright in the United States.

| File | Extracted from | Original file SHA-256 |
|---|---|---|
| `HMAC_DRBG-SHA256-no_reseed.rsp` | `drbgvectors_no_reseed.zip/HMAC_DRBG.rsp` | `9fdd7f11dbbe75e0a7e19c6ae57660008dd4e74672ebb67119cab287c7aa5a79` |
| `HMAC_DRBG-SHA256-pr_false.rsp` | `drbgvectors_pr_false.zip/HMAC_DRBG.rsp` | `4b7d03d4fb48c738c76baf09bd67d054514682f4fee36ff8741bec2ccd77b8d4` |
| `HMAC_DRBG-SHA256-pr_true.rsp` | `drbgvectors_pr_true.zip/HMAC_DRBG.rsp` | `806f71be8d100702450191d847bbfe3c405f31cdaca219eee6918cb77a7a2f55` |

Each file keeps the original header comments and every `[SHA-256]` group
(16 groups × 15 vectors) unchanged; other hash groups were removed and line
endings normalized to LF. `SHA256SUMS` covers the extracted files.

`python-reference.rsp` contains 20 independent test transcripts generated
with Python's standard-library HMAC. Run the reference generator and
compare its stdout with the fixture. The public workspace includes the
generator alongside this file as `generate-reference.py`.
