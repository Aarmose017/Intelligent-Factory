"""Generate ephemeral local CA, server, client, and rogue certificates for mTLS demos.

    python scripts/gen_certs.py [output_dir]
    python scripts/gen_certs.py --split /certs   # Docker Compose per-service volume isolation

Requires `openssl` on PATH (included in the project Dockerfile, Git for Windows, macOS, and Linux).
Never commit generated private keys; `certs/` is gitignored. Both CA private keys (`ca.key` and
`rogue-ca.key`) are deleted immediately after signing so no running container can forge certificates.
"""
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile


def _run(args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def _issue(out, name, cn, ca_crt, ca_key, ext_lines):
    key = out / f"{name}.key"
    csr = out / f"{name}.csr"
    crt = out / f"{name}.crt"
    ext = out / f"{name}.ext"
    ext.write_text("\n".join(ext_lines) + "\n", encoding="utf-8")
    _run(["openssl", "genrsa", "-out", str(key), "2048"])
    _run(["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={cn}", "-out", str(csr)])
    _run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
          "-CAcreateserial", "-out", str(crt), "-days", "30", "-sha256", "-extfile", str(ext)])
    csr.unlink(missing_ok=True)
    ext.unlink(missing_ok=True)
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass


def _copy(src_dir, dst_dir, names):
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        src = src_dir / name
        dst = dst_dir / name
        shutil.copy2(src, dst)
        if name.endswith(".key"):
            try:
                os.chmod(dst, 0o600)
            except OSError:
                pass


def generate(out_dir="certs", split=False):
    if shutil.which("openssl") is None:
        sys.exit("openssl not found on PATH. Run via `docker compose up` or install OpenSSL / Git Bash.")
    out = pathlib.Path(out_dir)
    if split:
        if (out / "receiver" / "receiver.crt").exists() and (out / "dashboard" / "dashboard.crt").exists():
            print(f"mTLS split certs already present in {out.resolve()}")
            return
    elif (out / "ca.crt").exists() and (out / "receiver.crt").exists():
        print(f"mTLS certs already present in {out.resolve()}")
        return

    # Sign inside a temporary directory so CA private keys never land on any mounted service volume.
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        ca_key, ca_crt = work / "ca.key", work / "ca.crt"
        _run(["openssl", "genrsa", "-out", str(ca_key), "2048"])
        _run(["openssl", "req", "-x509", "-new", "-nodes", "-key", str(ca_key), "-sha256", "-days", "30",
              "-subj", "/CN=FactoryResponse-Local-CA",
              "-addext", "basicConstraints=critical,CA:TRUE",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign",
              "-out", str(ca_crt)])
        _issue(work, "receiver", "receiver", ca_crt, ca_key, [
            "basicConstraints=CA:FALSE",
            "keyUsage=digitalSignature,keyEncipherment",
            "extendedKeyUsage=serverAuth",
            "subjectAltName=DNS:receiver,DNS:localhost,IP:127.0.0.1",
        ])
        for client, cn in (
            ("detector", "team-b-detector"),
            ("operator", "ics-operator"),
            ("watchdog", "response-watchdog"),
            ("dashboard", "response-dashboard"),
        ):
            _issue(work, client, cn, ca_crt, ca_key, [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature",
                "extendedKeyUsage=clientAuth",
            ])

        rogue_ca_key, rogue_ca_crt = work / "rogue-ca.key", work / "rogue-ca.crt"
        _run(["openssl", "genrsa", "-out", str(rogue_ca_key), "2048"])
        _run(["openssl", "req", "-x509", "-new", "-nodes", "-key", str(rogue_ca_key), "-sha256", "-days", "30",
              "-subj", "/CN=Untrusted-Rogue-CA",
              "-addext", "basicConstraints=critical,CA:TRUE",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign",
              "-out", str(rogue_ca_crt)])
        _issue(work, "rogue", "rogue-sender", rogue_ca_crt, rogue_ca_key, [
            "basicConstraints=CA:FALSE",
            "keyUsage=digitalSignature",
            "extendedKeyUsage=clientAuth",
        ])

        # Destroy CA private keys immediately before distributing leaf certs.
        ca_key.unlink(missing_ok=True)
        rogue_ca_key.unlink(missing_ok=True)

        # Ephemeral read-only viewer token so dashboard can poll GET /approvals without ALERT_KEY or OPERATOR_KEY.
        viewer_tok = work / "viewer.token"
        viewer_tok.write_text(secrets.token_hex(32), encoding="utf-8")
        try:
            os.chmod(viewer_tok, 0o600)
        except OSError:
            pass

        if split:
            # Least privilege: dashboard and watchdog never receive receiver/detector/operator keys.
            _copy(work, out / "receiver", [
                "ca.crt", "receiver.crt", "receiver.key",
                "detector.crt", "detector.key",
                "operator.crt", "operator.key",
                "rogue.crt", "rogue.key",
                "viewer.token",
            ])
            _copy(work, out / "watchdog", ["ca.crt", "watchdog.crt", "watchdog.key"])
            _copy(work, out / "dashboard", ["ca.crt", "dashboard.crt", "dashboard.key", "viewer.token"])
            print(f"Generated isolated per-service mTLS certs in {out.resolve()} (CA keys destroyed)")
        else:
            _copy(work, out, [
                "ca.crt", "receiver.crt", "receiver.key",
                "detector.crt", "detector.key",
                "operator.crt", "operator.key",
                "watchdog.crt", "watchdog.key",
                "dashboard.crt", "dashboard.key",
                "rogue.crt", "rogue.key",
                "viewer.token",
            ])
            print(f"Generated mTLS certs in {out.resolve()} (CA keys destroyed)")


if __name__ == "__main__":
    args = sys.argv[1:]
    split_mode = "--split" in args
    pos = [a for a in args if a != "--split"]
    generate(pos[0] if pos else "certs", split=split_mode)
