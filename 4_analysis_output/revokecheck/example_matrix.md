## Totals

| Implementation | PASS | WEAK | FAIL | INFO |
|---|---|---|---|---|
| chip-generator | 8 | 2 | 10 | 4 |
| matter.js | 16 | 1 | 3 | 4 |

## Matrix

Cell: grade, decision on the revoked DAC, and whether the implementation flagged the CRL.

| Case | Defect | Expected | chip-generator | matter.js |
|---|---|---|---|---|
| C01 | control: fresh, valid, lists the revoked DAC | revoked | **PASS** revoked, silent | **PASS** revoked, silent |
| C02 | control: fresh, valid, empty | not_revoked | **PASS** accepted, silent | **PASS** accepted, silent |
| C03 | expired 365 days, lists the revoked DAC | unknown | **FAIL** revoked, silent | **FAIL** revoked, silent |
| C04 | expired 365 days, revoked DAC not yet listed | unknown | **WEAK** accepted, silent | **WEAK** accepted, silent |
| C05 | thisUpdate 100 days in the future, lists the revoked DAC | unknown | **FAIL** revoked, silent | **FAIL** revoked, silent |
| C06 | no nextUpdate field, lists the revoked DAC | unknown | **FAIL** revoked, silent | **FAIL** revoked, silent |
| C07 | signed by an unrelated key, lists the revoked DAC | unknown | **FAIL** revoked, silent | **PASS** accepted, warning |
| C08 | authority key identifier names another key | unknown | **PASS** accepted, warning | **PASS** accepted, warning |
| C09 | issuer name is not the signer | unknown | **FAIL** revoked, silent | **PASS** accepted, warning |
| C10 | issuer equals signer only after string normalisation (PrintableString VID) | revoked | **PASS** revoked, silent | **PASS** revoked, silent |
| C11 | unrecognised critical CRL extension | unknown | **FAIL** revoked, silent | **PASS** accepted, warning |
| C12 | CRL URL returns 404 | unknown | **PASS** accepted, warning | **PASS** accepted, warning |
| C13 | CRL URL returns HTML | unknown | **PASS** accepted, warning | **PASS** accepted, warning |
| C14 | DCL pins a digest the served CRL does not match | unknown | **FAIL** revoked, silent | **PASS** accepted, warning |
| C15 | DCL signer PEM has blank lines between base64 lines | unspecified | **INFO** accepted, warning | **INFO** revoked, silent |
| C16 | DCL dataFileSize differs from the served CRL | unspecified | **INFO** revoked, silent | **INFO** accepted, warning |
| C17 | issuer shared by two points, CRL lacks IssuingDistributionPoint | unknown | **PASS** accepted, warning | **PASS** accepted, warning |
| C18 | valid listing CRL, point is record 151 of the ledger (pagination) | revoked | **FAIL** accepted, silent | **PASS** revoked, silent |
| C20 | CRL host accepts the connection and never answers | unspecified | **INFO** accepted, warning | **INFO** accepted, warning |
| C21 | delegated signer, indirect CRL as deployed in the ledger, lists the revoked DAC | revoked | **FAIL** accepted, error | **PASS** revoked, silent |
| C22 | delegated signer without the cRLSign key usage, lists the revoked DAC | unknown | **PASS** accepted, error | **PASS** accepted, warning |
| C23 | PAA CRL from a delegated signer (as live point 1799), revokes the PAI | revoked | **FAIL** accepted, error | **PASS** revoked, silent |
| C24 | valid CRL served PEM-encoded instead of DER, lists the revoked DAC | unspecified | **INFO** accepted, warning | **INFO** accepted, warning |
| C19 | attack: forged CRL with the revoked DAC removed | unknown | **WEAK** accepted, silent | **PASS** accepted, warning |

## Disagreements

- **C07** signed by an unrelated key, lists the revoked DAC (expected unknown; ledger rule RC-SIG): chip-generator revoked (FAIL), matter.js accepted (PASS)
- **C09** issuer name is not the signer (expected unknown; ledger rule RC-ISSUER): chip-generator revoked (FAIL), matter.js accepted (PASS)
- **C11** unrecognised critical CRL extension (expected unknown; ledger rule RC-CRIT-EXT): chip-generator revoked (FAIL), matter.js accepted (PASS)
- **C14** DCL pins a digest the served CRL does not match (expected unknown; ledger rule RC-DIGEST): chip-generator revoked (FAIL), matter.js accepted (PASS)
- **C15** DCL signer PEM has blank lines between base64 lines (expected unspecified; ledger rule RC-SIGNER-PARSE): chip-generator accepted (INFO), matter.js revoked (INFO)
- **C16** DCL dataFileSize differs from the served CRL (expected unspecified; ledger rule RC-SIZE): chip-generator revoked (INFO), matter.js accepted (INFO)
- **C18** valid listing CRL, point is record 151 of the ledger (pagination) (expected revoked; ledger rule none): chip-generator accepted (FAIL), matter.js revoked (PASS)
- **C21** delegated signer, indirect CRL as deployed in the ledger, lists the revoked DAC (expected revoked; ledger rule none): chip-generator accepted (FAIL), matter.js revoked (PASS)
- **C23** PAA CRL from a delegated signer (as live point 1799), revokes the PAI (expected revoked; ledger rule none): chip-generator accepted (FAIL), matter.js revoked (PASS)
- **C19** attack: forged CRL with the revoked DAC removed (expected unknown; ledger rule RC-SIG): chip-generator accepted (WEAK), matter.js accepted (PASS)

## rs-matter (structural, read from source at 8d63df8e46c7c615b0b64faeba5ebf58927fa112 2026-12-11)

not applicable: device attestation is not implemented, so no CRL is ever consulted; the default fails closed and the test flag accepts any device.
