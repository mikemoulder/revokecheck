"""RevokeCheck: verify that Matter device-attestation revocation actually works.

Two halves:
  * ledger monitor  -- snapshot the Distributed Compliance Ledger (DCL) and every
    CRL it points to, then audit each revocation distribution point;
  * differential harness -- feed identical synthetic credentials and CRLs to
    several Matter implementations and compare their verdicts.
"""

__version__ = "0.1.0"
