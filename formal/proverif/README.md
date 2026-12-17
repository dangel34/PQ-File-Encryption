# ProVerif models of the pqfile protocols

Symbolic models of how pqfile's file formats, signcrypt and sealed sender compose, checked with [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05. Tests and fuzzing check the implementation, and the KAT vectors check the primitives. These models check the protocol logic: whether the right values are bound together, whether a key or signature made for one purpose can be reused for another, and whether a dishonest recipient can turn a file it received into something else.

```bash
python formal/proverif/run.py /path/to/proverif   # or set PROVERIF, or put it on PATH
```

The models run in about a second. `.github/workflows/formal.yml` runs them in CI.

## What is proved

| Model | Property |
|-------|----------|
| `stream.pv` | v3 and v4 plaintext stays secret between honest parties. A recipient that accepts a file under the session key an honest sender used gets exactly the header fields and plaintext sent: the chunk-0 commitment binds the header, and the last-chunk flag stops truncation and extension. A v4 session key is never accepted as a v3 session key, so the two formats can't be confused. |
| `signcrypt.pv` | Secrecy, and sender authenticity against a dishonest recipient: a recipient of a file from S can't re-encrypt it to someone else as if S had sent it to them. This holds even when S's signing key also signs files, certificates, revocation lists and audit records over content the attacker picks, because each use has its own FIPS 204/205 context. |
| `sealed_sender.pv` | Secrecy, and authenticity against third parties, including anyone who holds the recipient's encryption key but not its identity key. |
| `sealed_sender_deniability.pv` | Deniability as observational equivalence: someone holding all of the recipient's secrets can't tell a file the sender sealed from one the recipient forged. |

## Attacks the models find

The files in `attacks/` must fail. Each one shows a weakness the models can find, so a passing property file means something.

| Model | What it shows |
|-------|---------------|
| `legacy_commitment.pv` | The v2 commitment (files without `VERSION_AUTH_BIT`, pqfile 4.2.4 and older) left header fields such as `compression_algo` unbound. |
| `signcrypt_legacy.pv` | Signcrypt before 4.5 (no recipient binding, empty context) allowed surreptitious forwarding. Such signatures are now refused. |
| `v4_insider.pv` | One recipient of a multi-recipient file can write different content that the other recipients accept. Plain encryption never authenticates the sender; use signcrypt or sealed sender. |
| `sealed_sender_kci.pv` | Key-compromise impersonation: whoever steals a recipient's identity key can seal files that recipient accepts from any sender. This is the cost of deniability, and `docs/SECURITY.md` documents it. |
| `signcrypt_not_deniable.pv` | The deniability experiment fails for signcrypt, as it should: signcrypt is meant to be non-repudiable. |

## What the models don't cover

- **Primitives are ideal.** The KEM can't be broken, hashes are random oracles, AEAD tags can't be forged and signatures are unforgeable. Whether ML-KEM, ML-DSA and the rest live up to that is outside the model (see the KAT vectors and `docs/SECURITY.md`). In particular, sealed sender rests on X25519 and is not post-quantum.
- **Symbolic AEAD is fully key-committing**, so the models show what the chunk-0 commitment binds, not what it adds against multi-key attacks on ChaCha20-Poly1305 and AES-GCM.
- **Encodings are unambiguous.** Header fields, AADs and hash inputs are modelled as tuples, so the models assume pqfile's fixed-length encodings can't be confused. Parsing is tested separately (fuzz targets, compat vectors).
- **Files have one or two chunks**, which is enough for truncation, extension and reordering. All the header fields the v3 commitment binds are one value, `hf`.
- **Not modelled yet:** v7-v9 anonymous formats (their goal is privacy, which needs equivalence queries over recipient sets), v10 passphrase files (the KDF and second factors), v11 time-lock, rekey and add-recipient, certificates and revocation, archives, and X25519 low-order points.
