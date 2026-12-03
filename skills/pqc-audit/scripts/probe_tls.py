#!/usr/bin/env python3
"""Non-mutating active Post-Quantum TLS (X25519MLKEM768) endpoint prober.

Probes HTTPS (port 443) and PostgreSQL STARTTLS (port 5432) hosts using
OpenSSL 3.5+ / 4.x to verify both default negotiation and forced hybrid PQC
support (X25519MLKEM768).

Usage:
  python3 probe_tls.py --acknowledge-authorized example.com api.example.com:443
  python3 probe_tls.py --acknowledge-authorized --file hosts.txt
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path


PQC_GROUP = "X25519MLKEM768"


def find_modern_openssl(explicit: str | None = None) -> tuple[str, str]:
    candidates = [
        explicit,
        "/opt/homebrew/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        shutil.which("openssl"),
    ]
    for cand in candidates:
        if not cand or not Path(cand).exists():
            continue
        try:
            out = subprocess.check_output([cand, "version"], text=True, stderr=subprocess.STDOUT).strip()
        except Exception:
            continue
        m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", out)
        if m:
            major, minor = int(m.group(1)), int(m.group(2))
            if major > 3 or (major == 3 and minor >= 5):
                return cand, out
    raise RuntimeError(
        "No OpenSSL >= 3.5.0 binary found. On macOS run `brew install openssl` "
        "(macOS LibreSSL and OpenSSL 3.0.x do not support X25519MLKEM768)."
    )


def parse_target(raw: str) -> tuple[str, int, str | None]:
    raw = raw.strip()
    raw = re.sub(r"^https?://", "", raw)
    raw = raw.split("/")[0]
    parts = raw.split(":")
    host = parts[0]
    port = int(parts[1]) if len(parts) >= 2 and parts[1] else 443
    starttls = parts[2] if len(parts) >= 3 and parts[2] else ("postgres" if port == 5432 else None)
    return host, port, starttls


def probe_one(openssl_bin: str, host: str, port: int, starttls: str | None, groups: str | None = None) -> dict:
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-brief",
        "-tls1_3",
        "-verify_return_error",
        "-verify_hostname",
        host,
    ]
    if starttls:
        cmd += ["-starttls", starttls]
    if groups:
        cmd += ["-groups", groups]
    try:
        r = subprocess.run(cmd, input=b"", capture_output=True, timeout=10)
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        proto = re.search(r"Protocol version:\s*(\S+)", out)
        cipher = re.search(r"Ciphersuite:\s*(\S+)", out)
        group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
        if not group:
            group = re.search(r"Peer Temp Key:\s*([^,\n]+)", out)
        ok = r.returncode == 0 and bool(proto and cipher)
        return {
            "ok": ok,
            "proto": proto.group(1) if proto else "FAIL",
            "cipher": cipher.group(1) if cipher else "-",
            "group": group.group(1).strip() if group else "classical/unknown",
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "proto": "TIMEOUT", "cipher": "-", "group": "-"}
    except Exception as exc:
        return {"ok": False, "proto": f"ERR({type(exc).__name__})", "cipher": "-", "group": "-"}


def supports_pqc(result: dict) -> bool:
    return result["ok"] and result["proto"] == "TLSv1.3" and result["group"] == PQC_GROUP


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe live endpoints for TLS 1.3 X25519MLKEM768 support.")
    parser.add_argument("targets", nargs="*", help="host, host:port, or host:port:starttls (e.g. db.example.com:5432:postgres)")
    parser.add_argument("--file", help="Path to newline-delimited list of targets")
    parser.add_argument("--openssl", help="Explicit path to OpenSSL >= 3.5 binary")
    parser.add_argument(
        "--acknowledge-authorized",
        action="store_true",
        help="Confirm that you own or are explicitly authorized to actively probe every target",
    )
    args = parser.parse_args()

    raw_targets = list(args.targets)
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                raw_targets.append(line)

    if not raw_targets:
        parser.print_help()
        return 1

    if not args.acknowledge_authorized:
        print(
            "ERROR: live TLS handshakes are active probes. Re-run with "
            "--acknowledge-authorized only after confirming every target is in scope.",
            file=sys.stderr,
        )
        return 2

    try:
        openssl_bin, version_str = find_modern_openssl(args.openssl)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Using: {openssl_bin} ({version_str})\n")
    print("| Target | Proto | Default Group | Forced Group | X25519MLKEM768 |")
    print("|---|---|---|---|---|")

    any_fail = False
    for raw in raw_targets:
        host, port, starttls = parse_target(raw)
        label = f"{host}:{port}" + (f" ({starttls})" if starttls else "")
        default_res = probe_one(openssl_bin, host, port, starttls)
        pqc_res = probe_one(openssl_bin, host, port, starttls, groups=PQC_GROUP)
        pqc_supported = supports_pqc(pqc_res)
        status = "PASS" if pqc_supported else "FAIL"
        if not pqc_supported:
            any_fail = True
        print(
            f"| `{label}` | {default_res['proto']} | `{default_res['group']}` | "
            f"`{pqc_res['group']}` | **{status}** |"
        )

    return 1 if any_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
