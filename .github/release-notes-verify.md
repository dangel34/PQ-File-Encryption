## Verifying this release

Every file here was built by GitHub Actions from the `__TAG__` tag. You can check that two ways.

**1. Signed checksums (cosign).** `checksums.txt` lists the SHA-256 of every other file, and `checksums.txt.bundle` is a keyless [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) signature over it, tied to this repository's release workflow. Download both into the folder with your files, then:

```bash
cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity "https://github.com/dangel34/PQ-File-Encryption/.github/workflows/release.yml@refs/tags/__TAG__" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

sha256sum --ignore-missing -c checksums.txt              # Linux
shasum -a 256 --ignore-missing -c checksums.txt          # macOS
```

On Windows (PowerShell), compare the hash with the file's line in `checksums.txt`:

```powershell
(Get-FileHash .\pqfile-x86_64-pc-windows-msvc.exe -Algorithm SHA256).Hash.ToLower()
```

**2. Build provenance (SLSA).** Each file except `checksums.txt` has a GitHub attestation recording the workflow run and commit that built it. With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify pqfile-x86_64-unknown-linux-gnu --repo dangel34/PQ-File-Encryption
```

The CLI binaries are built with `cargo auditable`, so `cargo audit bin <file>` checks their embedded dependency list against the RustSec database. CycloneDX SBOMs are attached as `sbom-*.cdx.json`.

The Windows installer, `.dmg`, `.deb`, `.rpm` and AppImage are not code-signed yet, so Windows SmartScreen and macOS Gatekeeper warn on first launch. The checks above are how to confirm they are genuine.

---

