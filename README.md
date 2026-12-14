# CryPGPackages | CPG v1

![CPG](assets/cpg.svg)

**Program container · signed distribution · portable installer**

[Format contract](docs/CPG-V1.md) · [Installer](cpg.py) · [Tests](tests/test_cpg.py)

DE: CPG ist das versionierte Programmformat für CryPG-Quellcode, kompilierte Programme, Bibliotheken und Ressourcen. Der Desktop-Installer prüft eine extern vertrauenswürdige Ed25519-Signatur und alle SHA-256-Dateihashes vor der Installation in einen neuen, benutzereigenen Ordner. Kein automatischer Programmstart, keine Systeminstallation.

EN: CPG v1 is a proposed implementation for source, compiled programs, libraries and resources. Python 3 and trusted OpenSSL required. Desktop CLI for Linux, Windows, macOS; Android/iOS/web payloads can be packaged but native installation is not implemented. One target per package. Tests pending until CI completes.

```sh
python cpg.py pack ./payload demo.unsigned --package demo --version 1.0 --target linux-x86_64 --executable bin/demo
python cpg.py manifest demo.unsigned manifest.json
# Sign exact manifest bytes using authorized external Ed25519 signer.
python cpg.py seal demo.unsigned demo.cpg --signature manifest.sig --public-key trusted.pem --openssl /usr/bin/openssl
python cpg.py verify demo.cpg --public-key trusted.pem --openssl /usr/bin/openssl
python cpg.py install demo.cpg ./demo-installed --public-key trusted.pem --openssl /usr/bin/openssl
```

No production release or signing authority is implied. License decision pending.

## CPG v2 — multi-target extension
[Multi-platform format](docs/CPG-V2.md) · [Masterclass DE/EN](docs/MASTERCLASS.md)
One .cpg contains multiple OS/architecture variants, selected by the desktop installer. CPG v1 remains compatible; v2 uses cpg_multi.py and requires a newly authorized signature. Android/iOS/WASM are distribution payloads, not native installer execution.
```sh
python cpg_multi.py --openssl /absolute/openssl --public-key publisher.pem pack examples/package.json demo.cpg.unsigned
# Sign through authorized external signer.
python cpg_multi.py --openssl /absolute/openssl --public-key publisher.pem verify demo.cpg
python cpg_multi.py --openssl /absolute/openssl --public-key publisher.pem install demo.cpg /absolute/new-directory
```
Both versions are drafts. No auto-run, no production approval.
