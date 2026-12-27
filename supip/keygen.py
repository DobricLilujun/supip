"""CLI utility to generate RSA key bundles for supip server and clients."""

from __future__ import annotations

import argparse
import os
import sys

from .crypto_util import generate_keypairs


def _write_secret_file(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    if os.name != "nt":
        os.chmod(path, 0o600)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate RSA key bundles (server.pem and client.pem) for supip."
    )
    parser.add_argument(
        "-o",
        "--out-dir",
        default="./keys",
        help="Output directory for server.pem and client.pem (default: ./keys)",
    )
    parser.add_argument(
        "--bits",
        type=int,
        default=2048,
        choices=[2048, 3072, 4096],
        help="RSA key size in bits (default: 2048)",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite existing key files if present",
    )
    args = parser.parse_args(argv)

    server_path = os.path.join(args.out_dir, "server.pem")
    client_path = os.path.join(args.out_dir, "client.pem")

    if not args.force:
        for p in (server_path, client_path):
            if os.path.exists(p):
                print(f"Error: {p} already exists. Use --force to overwrite.", file=sys.stderr)
                return 1

    server_pem, client_pem = generate_keypairs(key_size=args.bits)
    _write_secret_file(server_path, server_pem)
    _write_secret_file(client_path, client_pem)

    print(f"Generated RSA-{args.bits} key bundles:")
    print(f"  Server key -> {os.path.abspath(server_path)}  (deploy on Linux server)")
    print(f"  Client key -> {os.path.abspath(client_path)}  (deploy on Windows/Linux clients)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
