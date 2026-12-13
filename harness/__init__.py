"""Differential harness: one synthetic Matter attestation PKI, one set of revocation
cases, served by a local mock DCL, and replayed against several implementations.

Nothing here touches a real vendor key, device or CRL host. The PKI uses the Matter
test vendor ID 0xFFF1 and is regenerated for every run.
"""
