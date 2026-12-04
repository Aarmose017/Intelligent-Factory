"""Shared mTLS SSLContext helper for httpx 0.28+ clients (stub, watchdog, dashboard, healthcheck)."""
import os
import ssl


def tls_context(ca=None, cert=None, key=None):
    """Build an SSLContext from explicit paths or TLS_CA_CERT / TLS_CLIENT_CERT / TLS_CLIENT_KEY env vars.
    Returns None when no TLS settings are configured (plain HTTP local dev / tests)."""
    ca = ca or os.environ.get("TLS_CA_CERT")
    cert = cert or os.environ.get("TLS_CLIENT_CERT")
    key = key or os.environ.get("TLS_CLIENT_KEY")
    if not (ca or (cert and key)):
        return None
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert and key:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx
