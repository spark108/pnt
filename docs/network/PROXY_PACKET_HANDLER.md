# Proxy packet handler

PNT embeds these Go executables by runtime identifier. The helper exchanges
length-prefixed IP packets with PNT over standard input and output and uses
PNT's local SOCKS endpoint for TCP and UDP. PNT owns the TAP adapter and all
system network configuration.

Rebuild the payloads and notices from the repository root with Python 3 and
Go 1.24.10.

```sh
python scripts/tools/build-proxy-packets.py
```

Use `--go PATH` to select a Go executable outside PATH. Include the regenerated
archives and notices when changing the helper. Building or running PNT with
the bundled payloads uses the normal .NET toolchain.
