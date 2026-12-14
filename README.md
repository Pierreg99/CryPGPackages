# CryPGPackages — CPG Universal Program Format

![CPG](assets/cpg.svg)

[Format specification](docs/FORMAT.md) · [Deutsch / English masterclass](docs/MASTERCLASS.md) · [CI](../../actions)

**CPG-1** is a multi-target signed program container. Package CryPG-compiled artifacts, other native programs, libraries, WASM and data without changing their executable formats. One CPG can carry several OS/architecture variants.

| Platform | CPG packaging | Installer |
|---|---|---|
| Linux, Windows, macOS | implemented | user-directory prototype |
| Android, iOS | distribution variant | native OS install remains separate |
| Web/WASM | distribution variant | runtime integration pending |

Python 3.11+ and trusted OpenSSL with Ed25519 required. No package is executed automatically. The publisher supplies an externally trusted public key. An external signer seals the unsigned archive; private keys never belong in the repository.

```sh
python cpg.py --openssl /absolute/openssl --public-key publisher.pem pack package.json demo.cpg.unsigned
# Seal with authorized external signer.
python cpg.py --openssl /absolute/openssl --public-key publisher.pem verify demo.cpg
python cpg.py --openssl /absolute/openssl --public-key publisher.pem install demo.cpg /absolute/new-directory
```

Draft implementation; tests and platform acceptance pending. No license decision or production release implied.
