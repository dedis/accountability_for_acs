#!/usr/bin/env python3
"""Patch an MP-SPDZ checkout to enforce post-quantum TLS 1.3 inter-party channels.

1. Updates Networking/ssl_sockets.h to use TLS 1.3 and restrict key exchange to
   the specified post-quantum group (default: X25519MLKEM768, OpenSSL >= 3.5).
2. Updates Scripts/setup-ssl.sh to generate post-quantum ML-DSA party
   certificates (default: ml-dsa-65, OpenSSL >= 3.5).

Usage:
  python3 crates/revocation/mpc/patch_pq_tls.py /path/to/mp-spdz
  python3 crates/revocation/mpc/patch_pq_tls.py /path/to/mp-spdz --group X25519MLKEM768 --sig-alg ml-dsa-65
"""

from __future__ import annotations

import argparse
from pathlib import Path

MARKER = "SSL_CTX_set1_groups_list"


def patch_ssl_sockets(spdz_path: Path, group: str) -> bool:
    header = spdz_path / "Networking" / "ssl_sockets.h"
    if not header.is_file():
        raise FileNotFoundError(f"missing {header}")
    text = header.read_text(encoding="utf-8")
    if MARKER in text:
        print(f"[pq-tls] {header} already patched")
        return False

    old_ctx = "boost::asio::ssl::context(boost::asio::ssl::context::tlsv12)"
    new_ctx = "boost::asio::ssl::context(boost::asio::ssl::context::tlsv13)"
    if old_ctx not in text:
        raise RuntimeError(f"expected {old_ctx!r} in {header}")
    text = text.replace(old_ctx, new_ctx, 1)

    old_verify = "        add_verify_path(SSL_DIR);"
    new_verify = (
        "        add_verify_path(SSL_DIR);\n"
        "        if (SSL_CTX_set_min_proto_version(native_handle(), TLS1_3_VERSION) != 1)\n"
        '            throw runtime_error("failed to enforce TLS 1.3 on MP-SPDZ socket context");\n'
        f'        if (SSL_CTX_set1_groups_list(native_handle(), "{group}") != 1)\n'
        f'            throw runtime_error("failed to set PQ TLS group {group} (requires OpenSSL >= 3.5)");'
    )
    if old_verify not in text:
        raise RuntimeError(f"expected {old_verify!r} in {header}")
    text = text.replace(old_verify, new_verify, 1)

    header.write_text(text, encoding="utf-8")
    print(f"[pq-tls] patched {header} (TLS 1.3 + {group})")
    return True


def patch_setup_ssl(spdz_path: Path, sig_alg: str) -> bool:
    script = spdz_path / "Scripts" / "setup-ssl.sh"
    if not script.is_file():
        raise FileNotFoundError(f"missing {script}")
    text = script.read_text(encoding="utf-8")
    old_line = "openssl req -newkey rsa -nodes -x509"
    new_line = f"openssl req -newkey {sig_alg} -nodes -x509"
    if new_line in text:
        print(f"[pq-tls] {script} already uses {sig_alg}")
        return False
    if old_line not in text:
        raise RuntimeError(f"expected {old_line!r} in {script}")
    text = text.replace(old_line, new_line, 1)
    script.write_text(text, encoding="utf-8")
    print(f"[pq-tls] patched {script} ({sig_alg} certificates)")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("spdz_path", type=Path, help="Path to MP-SPDZ checkout")
    parser.add_argument(
        "--group",
        default="X25519MLKEM768",
        help="OpenSSL TLS 1.3 key-share group (default: X25519MLKEM768)",
    )
    parser.add_argument(
        "--sig-alg",
        default="ml-dsa-65",
        help="OpenSSL X.509 certificate signature algorithm (default: ml-dsa-65)",
    )
    args = parser.parse_args()

    changed = patch_ssl_sockets(args.spdz_path, args.group)
    patch_setup_ssl(args.spdz_path, args.sig_alg)
    if changed:
        print("[pq-tls] rebuild MP-SPDZ party binaries and rerun Scripts/setup-ssl.sh 3")


if __name__ == "__main__":
    main()
