# Releasing pqfile

This document covers the end-to-end steps for cutting a new release.

---

## Version numbering

The project uses semantic versioning (`MAJOR.MINOR.PATCH`).

| Change type | Example |
|---|---|
| Breaking change to the `.pqf` format or key format | 2.0.0 |
| New feature (new CLI subcommand, new GUI tab, new library function) | 1.1.0 |
| Bug fix or internal refactor with no user-visible change | 1.0.2 |

All four crates (`pqfile`, `pqfile-cli`, `pqfile-gui`, `pqfile-desktop`) are versioned together and always share the same version number.

The language bindings (`pqfile-python` on PyPI, `pqfile-node` on npm as `@dangel34/pqfile`, and `pqfile-mobile`) are versioned **in lockstep** with them as of 4.3.5, so every release republishes the bindings with whatever core changes it contains. Before that they sat at `0.1.0`, the publish workflows skipped a version that already existed, and the 4.3.4 binding fix never reached PyPI/npm.

---

## Before you start - allowed actions

The repository only runs actions on its allow-list (Settings > Actions > General > "Allow select actions"). An action from an owner not on that list fails the whole workflow at startup, and nothing before a release exercises `publish.yml`, so the 4.4.0 publish hit exactly this with `rust-lang/crates-io-auth-action`. Whenever a workflow gains an action from a new owner, add it to the list first, scoped to that one action (`owner/action@*`) rather than the whole owner. A quick check compares the owners in use with the list:

```bash
grep -rhoE "uses: [A-Za-z0-9_.-]+/[^@ ]+@" .github | sort -u
gh api repos/dangel34/PQ-File-Encryption/actions/permissions/selected-actions
```

Local actions (`uses: $/.github/actions/...`) are always allowed.

---

## Step 1 - Bump versions, commit, and tag

Run the script from the repo root:

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\bump-version.ps1  X.Y.Z
```

Optionally include a one-line RPM changelog summary (defaults to "Version bump"):

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\bump-version.ps1  X.Y.Z -SpecChangelog "Fix foo and bar"
```

The script does the following automatically, aborting early if anything fails:

1. **Pre-flight**: verifies you are on `main` with a clean working tree and that the `vX.Y.Z` tag does not already exist locally or on the remote.
2. **Checks**: runs `cargo fmt --check`, `cargo clippy --workspace --all-targets` (deny warnings), and `cargo test --workspace`; the bump will not proceed if any of them fails.
3. **Version replacements**: updates all version fields across the codebase (`Cargo.toml` package versions, inter-crate dependency version constraints, Inno Setup `.iss`, RPM `.spec` version + changelog entry, `docs/BUILDING.md` example path, `docs/CHANGELOG.md` release-date stamp, `sonar-project.properties`), plus the language bindings: `pqfile-python`'s `Cargo.toml` and `pyproject.toml`, `pqfile-node`'s `Cargo.toml`, `package.json` (version and every per-platform `optionalDependencies` pin) and the version checks embedded in the generated `index.js`, and `pqfile-mobile`'s `Cargo.toml`. `pqfile-gui`'s `APP_VERSION` reads `env!("CARGO_PKG_VERSION")` and needs no manual update.
4. **Lock files**: regenerates the root `Cargo.lock` via `cargo check --workspace`, the four workspace-excluded lockfiles (`fuzz`, `pqfile-python`, `pqfile-node`, `pqfile-mobile`) via an offline `cargo update -p pqfile` that moves only the path-dependency entries, and `pqfile-node/package-lock.json` via `npm install --package-lock-only`. CI runs the excluded crates with `--locked`, so skipping this fails CI after the tag is already pushed (which is what happened with v4.3.4).
5. **Commit, tag, push**: creates a `chore: bump version to X.Y.Z` commit, tags it `vX.Y.Z`, and pushes both to `origin`.

---

## Step 2 - Wait for CI

Pushing to `main` and the tag triggers two workflows in parallel:

### Release workflow (`.github/workflows/release.yml`)

Triggered by the `vX.Y.Z` tag. Runs the following jobs in order:

1. Version consistency check across all `Cargo.toml`, `.iss`, `.spec`, and the binding manifests (`pyproject.toml`, `package.json`) (no separate test job: CI already ran fmt, clippy, and the full suite on the same commit).
2. Multi-platform builds: Linux x86_64, macOS x86_64, macOS arm64, Windows x86_64 (CLI + desktop GUI), built with `cargo auditable` so the dependency tree is embedded in each binary (scannable via `cargo audit bin`).
3. Native OS packages, built from the already-built binaries above rather than rebuilding: a Windows installer via Inno Setup, a Linux `.deb` (`cargo-deb`) and `.rpm` (`cargo-generate-rpm`), a Linux AppImage (`linuxdeploy`) for the desktop GUI, and a macOS `.app` bundle + DMG (`create-dmg`) for the desktop GUI. **None of these are code-signed or notarized** - Windows SmartScreen and macOS Gatekeeper will both warn on first launch until that's set up separately (tracked in `docs/ROADMAP.md`); users on macOS need to right-click → Open once to bypass Gatekeeper.
4. WASM web app build, archived as `pqfile-web.tar.gz`.
5. SHA-256 checksums for all artifacts + CycloneDX SBOMs (`sbom-pqfile.cdx.json`, `sbom-pqfile-gui.cdx.json`, `sbom-pqfile-desktop.cdx.json`).
6. SLSA build provenance attestations for all artifacts (verify with `gh attestation verify <file> --repo dangel34/PQ-File-Encryption`) and a keyless cosign signature over `checksums.txt`.
7. Creates a **draft** GitHub release with all artifacts attached via the GitHub API. The notes start with "Verifying this release" (the exact `cosign verify-blob`, checksum and `gh attestation verify` commands, from `.github/release-notes-verify.md` with the tag filled in), followed by GitHub's generated notes. Edit that file to change the instructions for future releases.
8. Deploy job (runs on the self-hosted Raspberry Pi runner after the release is created): downloads the WASM artifact, rsyncs it to `/var/www/pqfile/`, and purges the Cloudflare cache.

Monitor progress in the **Actions** tab on GitHub. Once complete, open the draft release on GitHub (`https://github.com/dangel34/PQ-File-Encryption/releases`), review the auto-generated notes, and click **Publish release**. The deploy job runs automatically and requires no manual action.

---

## After the release

- Verify the GitHub Release page shows the correct assets and tag (including `sbom-*.cdx.json`, `.deb`, `.rpm`, `.AppImage`, `.dmg`).
- Verify `checksums.txt` lists all expected files and SHA-256 hashes are correct.
- Run the "Verifying this release" commands from the release body against one downloaded file, exactly as written, to confirm the instructions work for that tag.
- Update the package manifests: `python scripts/update_packaging.py vX.Y.Z`, then copy the changed files to the Homebrew tap, Scoop bucket, winget-pkgs fork and AUR repository (`packaging/README.md`). One-time setup for those channels, and for the npm macOS/Linux packages, is in `packaging/README.md`.
- Smoke-test the downloaded binary: generate a key pair, encrypt a file, decrypt it.
- Once "Publish Node.js bindings" has finished, refresh the npm lockfile: `cd pqfile-node && npm install --package-lock-only --ignore-scripts`, then commit `pqfile-node/package-lock.json`. The version bump had to record the new platform packages as unresolved (they weren't published yet), and CI's `npm ci` rejects that lockfile as soon as they are.
- The Linux `.deb`/`.rpm`/AppImage and macOS DMG are new as of the packaging automation added after 4.3.0 - the first release that builds them is worth a closer look than usual: install the `.deb`/`.rpm` in a clean container/VM, mount the DMG and launch the `.app` (right-click → Open on macOS), and extract-and-run the AppImage, since none of this has been exercised by a real release yet.

---

## Publishing to crates.io

Publishing `pqfile` and `pqfile-cli` is **automated** via `.github/workflows/publish.yml`, which triggers when a draft release is published on this repository's own commits (forks cannot trigger it).

The workflow:
1. Checks out the released tag and skips any crate version already on crates.io.
2. Runs `cargo semver-checks` for `pqfile` against the latest published version.
3. Exchanges the job's GitHub OIDC token for a short-lived (30 minute) crates.io token via `rust-lang/crates-io-auth-action` (crates.io Trusted Publishing). No long-lived `CARGO_REGISTRY_TOKEN` secret is used.
4. Publishes `pqfile`, then publishes `pqfile-cli`, retrying for up to 12 minutes while the sparse index catches up.

No manual steps are needed per release. Monitor the **Actions** tab for the "Publish to crates.io" workflow.

**One-time setup for Trusted Publishing** (done once per crate, by an owner): on crates.io, open each crate's **Settings -> Trusted Publishing** page (`pqfile` and `pqfile-cli`) and add a GitHub publisher with repository owner `dangel34`, repository `PQ-File-Encryption`, workflow filename `publish.yml`, and environment `release`. After the first successful OIDC publish, delete the old `CARGO_REGISTRY_TOKEN` repository secret and revoke that token at <https://crates.io/settings/tokens>.

### Emergency manual publish

If the automated workflow fails and a manual publish is needed:

1. Commit all changes locally (`cargo 1.73+` refuses to publish with uncommitted changes).
2. Log in: `cargo login` (token from <https://crates.io/settings/tokens>).
3. Dry run first: `cargo publish --dry-run -p pqfile`.
4. Publish: `cargo publish -p pqfile --locked`.
5. Wait for index propagation, then: `cargo publish -p pqfile-cli --locked`.

### What not to publish

Do **not** publish `pqfile-gui` or `pqfile-desktop`. They require system GUI libraries and are not useful as library crates. The WASM web app is deployed via the release workflow.

### Verifying the publish

- `pqfile`: <https://crates.io/crates/pqfile>
- `pqfile-cli`: <https://crates.io/crates/pqfile-cli>
- docs.rs (auto-built within a few minutes): <https://docs.rs/pqfile>

---

## Publishing the language bindings

Also automated, and triggered by the same **Publish release** click as crates.io:

- **PyPI** (`.github/workflows/publish-python.yml`): builds one wheel per platform (Windows x64, macOS x86_64/arm64, manylinux x86_64) plus an sdist with maturin and uploads them via PyPI Trusted Publishing (OIDC). It has a `workflow_dispatch` trigger taking a `tag` input for re-running against an already-published release.
- **npm** (`.github/workflows/publish-node.yml`): builds the native addon for the four `napi.targets`, arranges the per-platform packages (`napi create-npm-dirs` + `napi artifacts`), publishes each one with `npm publish`, then publishes the root `@dangel34/pqfile` package, all via npm Trusted Publishing (OIDC). A platform package that has never existed on npm is skipped with a warning, because Trusted Publishing can only be configured on an existing package; see `pqfile-node/README.md` for the one-off manual bootstrap.

Both workflows fail immediately if the binding manifest version doesn't match the release tag, rather than silently skipping as they did before 4.3.5. Both skip anything already published, so re-running after a partial failure is safe.

### Verifying the binding publish

- PyPI: <https://pypi.org/project/pqfile/>
- npm: <https://www.npmjs.com/package/@dangel34/pqfile> (and `@dangel34/pqfile-win32-x64-msvc`)

---

## Release announcement checklist

In addition to the standard release notes, include the following for versions that contain breaking changes:

- **Shamir share format (v3.2.x and later)**: The share PEM body changed from an 8-byte to a 16-byte public key fingerprint. Shares produced by v3.1.x and earlier cannot be decoded by v3.2.x and later. Users who split keys before upgrading must reconstruct from the original private key and split again. Include explicit migration instructions in the announcement.
- **Hybrid HKDF (v3.2.x)**: The HKDF for the hybrid X25519+ML-KEM-768 key exchange was corrected. Files encrypted with a hybrid key before v3.2.x cannot be decrypted by v3.2.x and later. Re-encrypt those files before upgrading.
- **signcrypt parameter order (v3.3.x)**: `sign_passphrase` moved to the last argument position in `signcrypt` and `signcrypt_bytes`. Callers that used positional arguments must update their code.
