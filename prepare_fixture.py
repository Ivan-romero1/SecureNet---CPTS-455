#!/usr/bin/env python3
"""Create the deterministic, uncompressed 8 MiB evaluation download fixture."""
import hashlib
import pathlib


def main():
    path = pathlib.Path(__file__).resolve().parent / "caddy/site/payload.bin"
    size = 8 * 1024 * 1024
    payload = hashlib.shake_256(b"SecureNet-CPTS455-evaluation-v1").digest(size)
    path.write_bytes(payload)
    print(f"{path}: {size} bytes; sha256={hashlib.sha256(payload).hexdigest()}")


if __name__ == "__main__":
    main()
