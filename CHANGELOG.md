# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `invariant robotics validate-profiles --strict` enforces the deferred
  v11 5.3 consistency rules in a form every correct profile meets:
  - a static proximity zone must intersect the workspace (otherwise its
    derating can never fire)
  - collision pairs may not repeat or link a link to itself
  - exclusion-zone, proximity-zone and end-effector names must be unique
  The two advisories the profile cannot express (collision-pair link
  existence, end-effectors required) are dropped, with the reasons noted.
  All 34 built-in profiles pass.
- TPM policy authority (`TPM2_PolicyAuthorize`), so boot-bound keys
  survive firmware updates. `TpmKeyStore::seal_with_authority` / `keys
  generate --store tpm --tpm-policy-authority authority.pub.pem` seal
  under PolicyAuthorize by an offline ECDSA P-256 key.
  `TpmKeyStore::pcr_policy_digest` / `keys tpm-policy` produce the digest
  to sign (`openssl dgst -sha256 -sign`), and
  `TpmKeyStore::authorize_policy` / `keys tpm-authorize` append the
  signature. Each sealed key carries its own `policyRef`
  (`SHA-256("invariant/tpm-policy-ref/v1\0" || kid)`), and `tpm-policy
  --sealed` writes the digest followed by that ref, so a signature for one
  key cannot open another sealed to the same authority. At open, each
  signed policy is tried newest first: PolicyPCR,
  `TPM2_VerifySignature` by the TPM, then PolicyAuthorize. No new crypto
  dependency; the authority's secret never touches the machine.
- `invariant biosynthesis calibrate-homology --panel panel.json
  [--engine kmer|hmmer]` scores a homology engine on a labeled panel and
  reports FN/FP rates, their 95% upper bounds and the acceptance-gate
  verdict (exit 0 met, 1 not met, 3 engine error). With HMMER it uses
  `try_scan`, so a `phmmer` failure aborts the run instead of being scored
  as a detection. New CLI feature `hmmer`.
- TPM boot-state binding. `TpmKeyStore::seal_with_pcrs` and `keys
  generate --store tpm --tpm-pcrs 0,2,4,7` seal under a `TPM2_PolicyPCR`
  policy over the current SHA-256 PCR values. The sealed object then has
  userWithAuth clear, so only a policy session whose PCRs still match can
  unseal it. Sealed files gain an optional `pcrs` field; older files are
  unchanged and still open.
- `--key-store` / `--key-id` on `robotics serve`, `intent`, `profile
  sign` and `assemble`, matching `validate`. `serve --trust-plane` still
  requires `file`. New `sign_pca_with` and `sign_manifest_with` sign PCAs
  and proof-package manifests with any `SigningIdentity`.
- `invariant robotics validate --key-store {file|os-keyring|tpm|yubihsm}`
  (with `--key-id` for yubihsm) signs verdicts, actuation commands and the
  audit log with a key store instead of a secret key file. For
  `os-keyring`, `--key` is the public key file and must match the keyring
  entry. `--mode forge` still requires `file`. New CLI feature `yubihsm`.
- `invariant_core::keys::SigningIdentity`: an in-memory key or any
  `KeyStore`. Store signatures are verified against the store's public key
  before use.
- HMMER homology engine. With the `hmmer` feature on
  `invariant-biosynthesis`, `HmmerHomologyEngine` runs HMMER's `phmmer`
  as a subprocess (no FFI) and reports query frames whose full-sequence
  bit score and E-value pass its thresholds. `try_scan` returns errors.
  `scan` fails closed with an `hmmer-unavailable` match when `phmmer`
  cannot run. A new CI job tests it against real `phmmer` with benign
  proteins. The D1–D6 rescreen still uses the k-mer engine, and the
  curated-reference acceptance gate is still open.
- TPM 2.0 key store (spec-v11 4.1, `tpm` half). TPM 2.0 has no Ed25519,
  so with the new `tpm` feature (`tss-esapi` 7.7, needs the native
  `tpm2-tss` library) `TpmKeyStore::seal` seals the Ed25519 seed to the
  TPM. The result is a keyed-hash object under the owner storage primary,
  fixed to that TPM and parent, written as a 0600 JSON file.
  `TpmKeyStore::open` unseals it and checks the recorded public key. Both
  run in a salted, parameter-encrypted HMAC session.
  `invariant keys generate --store tpm` (CLI feature `tpm`) writes the
  sealed file. A new CI job tests against two `swtpm` instances and
  checks that the second cannot unseal the first's file. `deny.toml` now
  allows `Apache-2.0 WITH LLVM-exception` (target-lexicon, a build
  dependency of tss-esapi).
- YubiHSM 2 key store (spec-v11 4.1, `yubihsm` half). With the new
  `yubihsm` feature, `YubiHsmKeyStore` signs with an on-device Ed25519
  key through `yubihsm-connector`. `open_key_store("yubihsm", kid,
  Some(config.json))` reads `{connector_url, auth_key_id, key_id,
  password_env}`; the password comes from an environment variable, never
  the file. Each device signature is verified against the key's public
  half before use (fail closed). Tested against the `yubihsm` crate's
  MockHSM (`yubihsm-mockhsm` feature, new CI job); a real device test runs
  with `YUBIHSM_AVAILABLE=1`. Known issue: this opt-in feature pulls
  `crypto-bigint` 0.5 (RUSTSEC-2026-0387) through yubihsm's ECDSA types.
  The store only uses on-device Ed25519, and no patched 0.5.x exists.
- OS keyring key store (spec-v11 4.1, `os-keyring` half). With the new
  `os-keyring` feature, `OsKeyringStore` keeps the Ed25519 seed in the OS
  credential manager (macOS Keychain, Linux kernel keyutils, Windows
  Credential Manager) under service `invariant`, account = kid.
  `invariant keys generate --store os-keyring` (CLI built with
  `--features os-keyring`) stores the secret there and writes only the
  public key to `--output`. It refuses to replace an existing entry
  without `--force`. A new CI job round-trips a key through Linux keyutils.
- Webhook witness (spec-v11 4.2, webhook half). `WebhookWitness` POSTs
  each audit entry as `{sequence, hash, signature}` and a log's Merkle
  root as a `WitnessRecord`. It requires 2xx and, with a receiver key
  configured, a valid `X-Invariant-Witness-Sig` Ed25519 countersignature
  over the response body; otherwise it fails closed and the entry stays
  queued. The queue is bounded at 10,000 entries (oldest dropped, counted,
  alerted). New CLI: `invariant robotics audit witness --log FILE --url URL
  [--receiver-key KEY] [--entries]`. Plain `http://` only, like the
  webhook alert sink (no TLS stack in `invariant-core`).
- S3 audit replication (spec-v11 4.2, S3 half). `S3Replicator` writes
  queued audit entries as sequence-range objects
  (`{prefix}/{shard}/{first:020}-{last:020}.jsonl`) and records progress in
  a `last_replicated_sequence` sidecar object. A restarted process reads
  the sidecar and does not re-push. Connection failures and 429/5xx are
  retried with exponential backoff and jitter. On persistent failure the
  queue spills to an optional local spool file, which is reloaded on the
  next start. The in-memory queue is bounded at 10,000 entries. Requests
  are signed with AWS Signature V4, implemented on `sha2` and pinned to
  the RFC 4231 and AWS S3 test vectors, so no AWS SDK is added. Plain
  `http://` only. An integration test against MinIO runs under the new
  `replication-integration` feature, and CI runs it.
- Wire-shape red-team harness
  (`crates/invariant-fuzz/src/robotics/protocol/wire.rs`) covering campaign
  spec IDs N-03 (grammar-based fuzzing) and N-09 (type confusion) against
  the raw JSON form of a `Command`.
- Spec-ID coverage is now a hard test: every ID in
  `docs/robotics/spec-15m-campaign.md` must be covered by a generator or a
  registered out-of-band harness. All 106 are covered.
- N-05 differential fuzzing: an independent Python reference validator
  (`fuzz/reference/`) for P1–P6 and P8, diffed against the Rust validator
  over 50,000 seeded adversarial commands on every `cargo test` run. P4
  (acceleration) is driven with a previous command; P6 (exclusion zones)
  with end-effectors aimed at zone surfaces and randomized conditional-zone
  overrides.

### Changed
- `ValidatorConfig::new`, `Watchdog::new`, `AuditLogger::{new, resume,
  open_file}` now take `impl Into<SigningIdentity>`; existing callers that
  pass a `SigningKey` compile unchanged. `build_signed_actuation_command`
  takes `&SigningIdentity`. New error variants `ValidatorError::Signing`
  and `AuditError::Signing` report a key store that failed to sign.
- `ManifestInputs::signing_key` is now `Option<(SigningIdentity, String)>`.
  New error variants `AuthorityError::SigningFailed` and
  `ProofPackageError::Signing`. `serve` no longer keeps extra raw copies
  of the key bytes; the inline `zeroizing` helper it needed is removed
  (`SigningKey` zeroizes itself on drop).
- `TpmKeyStore::new(kid)` (a stub) is replaced by `TpmKeyStore::seal` /
  `TpmKeyStore::open`; `open_key_store("tpm", kid, path)` now requires the
  sealed file path and checks its kid.
- `YubiHsmKeyStore::new(kid)` (a stub) is replaced by
  `YubiHsmKeyStore::open(kid, &YubiHsmConfig)`, and `open_key_store` for
  `yubihsm` now requires a config path. `keys generate --store yubihsm`
  still exits 2, now pointing at on-device generation.
- `OsKeyringStore::new(kid)` (a stub that always failed) is replaced by
  `OsKeyringStore::open(kid)`, which loads the key, plus `store` and
  `delete`. Without the `os-keyring` feature these return `Unavailable`.
- `S3Replicator::new` now takes an `S3Config` (endpoint, region, bucket,
  prefix, shard, credentials) instead of `(bucket, prefix)`; the old
  constructor only built a stub that always returned `Unavailable`.
- `rand` 0.8 → 0.10 workspace-wide, required by ed25519-dalek 3 (rand_core
  0.10). OS randomness is now `rand_core::UnwrapErr(rand::rngs::SysRng)`;
  `generate_keypair` takes any `R: CryptoRng + ?Sized`. The simulator's
  determinism guard also forbids `SysRng` and `rand::rng()`.

### Fixed
- Clopper–Pearson bounds were approximations labeled exact. The core
  `proof_package::clopper_pearson_upper` used a Wilson score interval
  whenever any events occurred, which under-covers for small counts (n=10,
  k=1: 0.40 versus the exact 0.44). The biosynthesis copy used a normal
  approximation throughout. Both now share one exact one-sided bound,
  computed by inverting the regularized incomplete beta function and
  checked against `scipy.stats.beta.ppf` to 1e-8. Published proof-package
  bounds with nonzero escapes change slightly; zero-escape bounds were
  already exact and are unchanged.
- The homology acceptance gate (`CalibrationResult::meets_acceptance_gate`)
  checked point estimates, so a panel of one positive and one negative
  "met" FN ≤ 1e-4. It now requires the 95% upper bounds to meet the gate.
- The TPM key store never flushed its HMAC session, and leaked the storage
  primary if starting the session failed. Without a resource manager (a
  bare `swtpm` or `/dev/tpm0`) each leak held one of the TPM's few
  transient slots until reset. Both are now flushed on every path.
- With the `hmmer` feature, `HmmerHomologyEngine::scan` was a stub that
  returned no matches, so a screen using it would have passed every
  sequence. The validator's `homology_engine_status` check also claimed
  "uses HMMER profile-HMM engine" although the rescreen always uses the
  k-mer engine. It now reports the k-mer engine in every build.
- The cargo-deny CI job (which checks all features) failed after the
  YubiHSM key store landed. Its two advisories, RUSTSEC-2026-0387 (opt-in
  `yubihsm`) and RUSTSEC-2026-0620 (test-only `yubihsm-mockhsm`), are now
  explicit ignores in `deny.toml`, each with its justification.
- The cargo-fuzz workspace (`fuzz/`) did not resolve after `invariant-core`
  was published as `invariant-protocol`, so no libFuzzer target had built
  since 0.0.3. It now builds, and a new CI job type-checks it on stable.
- `invariant robotics generate15m` allocation table now matches the
  campaign spec §3 exactly. 102 of 106 rows had drifted in scenario name
  and/or episode count (whole categories C–N were relabeled). A new test
  parses the spec and fails on any drift. The documented `generate-15m`
  spelling is accepted as an alias.
- Campaign spec §2.1 subtotals for Category A (3,000,000 → 3,100,000) and
  Category I (1,500,000 → 1,400,000) now agree with the per-scenario
  tables, which already summed to the 15,000,000 total.

### Security
- `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649 and two other serde_json
  advisories).
- `ed25519-dalek` 2 → 3, which moves `curve25519-dalek` 4.1.3 → 5.1.0 and
  clears RUSTSEC-2026-0620 (AVX-512 backend scalar-multiplication bug).
  `deny.toml` carries no advisory ignores.
- P1 (joint limits) now rejects a command that names the same joint more
  than once. Previously each copy was range-checked on its own, so an
  ambiguous command could be approved.

## [0.0.3] - 2026-05-19

### Changed
- **First publish from the unified Invariant workspace.** Two of the eight
  crate names are already claimed on crates.io by another owner, so this
  release renames the published packages while preserving the in-source
  module names via `package = "..."` aliasing:
  - `invariant-core` (workspace alias) → published as **`invariant-protocol`**
  - `invariant-cli` (workspace alias) → published as **`invariant-firewall`**
    (the bare `invariant` name on crates.io was also taken; the
    installed binary is still named `invariant`)
  - Six other crates publish under their natural names:
    `invariant-robotics`, `invariant-biosynthesis`, `invariant-eval`,
    `invariant-sim`, `invariant-coordinator`, `invariant-fuzz`.
- Workspace version reset to `0.0.3` to mark a fresh publishing lineage.
- Each domain crate now ships its own copy of the profile JSON under
  `crates/<crate>/profiles/` so `cargo publish` tarballs are self-contained;
  CI enforces sync against root `profiles/`.
- GitHub Actions versions normalised (`checkout@v4`, `upload-artifact@v4`,
  `download-artifact@v4`, `setup-python@v5`, `action-gh-release@v2`).
- `.gitignore` now covers nested `target/` directories, fuzz artifacts,
  release packaging output, and SBOMs; `fuzz/target/` and `fuzz/Cargo.lock`
  were untracked from the repo.

## [0.2.0] - 2026-05-14

### Changed
- **Workspace version bumped to 0.2.0.** Marks the first published release
  from the unified Invariant workspace. The two previously-standalone
  crates `invariant-robotics` and `invariant-biosynthesis` now ship from
  this monorepo at https://github.com/clay-good/invariant; their
  `description`, `repository`, and `homepage` fields advertise the move so
  the canonical source is unambiguous on crates.io. Older standalone
  publishes (`invariant-robotics` ≤ 0.0.x, `invariant-biosynthesis` ≤
  0.0.x) remain installable but should be considered superseded.
- All eight workspace crates now ship explicit `keywords`, `categories`,
  `repository`, and `homepage` metadata for crates.io discoverability.

### Changed (Phase 1b generification)
- **Phase 1b generification.** The audit logger and differential comparison
  logic — previously duplicated between `invariant-robotics` and
  `invariant-biosynthesis` — now live in `invariant-core`:
  - `invariant_core::models::audit::{AuditEntry, SignedAuditEntry}` are
    parameterized over the input type `I` and verdict type `V`. JSONL
    on-disk format unchanged (the input is serialized under the legacy
    field name `command`).
  - `invariant_core::audit::{AuditError, AuditVerifyError, AuditLogger,
    verify_log}` carries the hash-chain, Ed25519 signing, and O_APPEND
    file-backed flavor.
  - `invariant_core::differential::{CheckDisagreement, DifferentialResult,
    compare_verdicts, VerdictView, CheckView}` carries the pure
    comparison logic; domain crates implement the two trait pair on their
    concrete `Verdict` / `CheckResult`.
  - Domain crates retain the same public API via thin shims (type aliases
    for `AuditLogger<W>` and `AuditEntry`, a `verify_log` wrapper that
    fixes the generics, and a per-domain `DifferentialValidator<'a>`
    composing two domain `ValidatorConfig`s). Downstream code does not
    need to change.

## [0.1.0] - 2026-05-14

### Changed
- Unified `invariant-robotics` and `invariant-biosynthesis` into a single
  Cargo workspace. The two products now share a common
  `invariant-core` crate (PIC/PCA chain, audit log, key management,
  intent narrowing, monitors, replication, proof-package generation,
  incident response) and a keystone `ValidationInput` /
  `DomainCheck` / `DomainProfile` trait surface.
- Single CLI binary `invariant` replaces `invariant-robotics-cli` and
  `invariant-bio`. Dispatch is `invariant <domain> <subcommand>` —
  `invariant robotics validate ...`, `invariant biosynthesis validate ...`,
  `invariant keys generate ...`. The full subcommand surface from both
  source CLIs is preserved (19 robotics + 12 biosynthesis subcommands).
- Merged `invariant-sim`, `invariant-eval`, `invariant-fuzz` crates carry
  per-domain modules (`pub mod robotics;` + `pub mod biosynthesis;`).
- `invariant-coordinator` (multi-robot coordination) is robotics-only
  and depends on `invariant-robotics`.
- Built-in profiles relocated: `profiles/robotics/` (34 robot JSONs)
  and `profiles/biosynthesis/` (6 synthesizer JSONs).
- Coset upgraded from 0.3 → 0.4 across the unified workspace
  (biosynthesis was on 0.3; the wire format is stable across the bump
  but the API surface changed slightly).

### Migration notes
- Downstream code: rename `invariant_robotics_core::*` →
  `invariant_robotics::*` and `invariant_biosynthesis_core::*` →
  `invariant_biosynthesis::*`. The shared protocol modules
  (`authority`, `keys`, `monitors`, `proof_package`, `replication`,
  `incident`, `util`) are re-exported from both domain crates so most
  imports change only the crate prefix.
- Bio's `ValidationError` retains its bio-specific variants
  (`ProfileFieldInvalid`, `BundleFieldInvalid`); only `AuthorityError`
  is shared via `invariant-core`.
- Bio's intent templates (`synthesize_dna_fragment`, etc.) are exposed
  via `invariant_biosynthesis::intent`; robotics templates
  (`pick_and_place`, etc.) via `invariant_core::intent` (re-exported as
  `invariant_robotics::intent`).

## Pre-unification history (robotics)

## [0.0.3] - 2026-04-16

### Added
- 21 new robot profiles: Fourier GR-1, Tesla Optimus, Figure 02, BD Atlas, Agility Digit, Sanctuary Phoenix, 1X NEO, Apptronik Apollo, Unitree Go2, ANYbotics ANYmal, Unitree A1, Allegro Hand, LEAP Hand, PSYONIC Ability Hand, Spot+Arm, Hello Stretch, PAL TIAGo, and 4 adversarial test profiles (total: 34)
- Dry-run validation coverage for all 34 profiles across all scenario types
- 15M campaign config generator updated for 34 profiles (272 configs)
- Cross-profile dry-run test suites for hands, mobile manipulators, and new humanoids
- ExclusionZone geometry validation at profile load time
- EnvironmentConfig warning_temperature_c validation
- Per-connection joint state tracking in Unix socket bridge (enables P4 acceleration checks)
- Environment configs for 9 profiles (franka_panda, humanoid_28dof, quadruped_12dof, ur10, ur10e_haas_cell, shadow_hand, allegro_hand, leap_hand, psyonic_ability)
- End-effector configs for 5 profiles (franka_panda, humanoid_28dof, unitree_g1, unitree_h1, ur10)
- Per-IP rate limiting for `invariant serve` (`--rate-limit` flag) with automatic stale-entry cleanup
- Audit log size limit (`AuditError::LogFull`) to prevent silent disk exhaustion
- Bridge connection limits via tokio Semaphore (default: 256 max connections)
- Bridge per-message read timeout (30s) and per-response write timeout (10s)
- `--fail-on-audit-error` flag for L1 audit completeness enforcement (HTTP 503 on write failure)
- Audit error counter exposed on `/health` endpoint for monitoring audit trail degradation
- Python test job in CI workflow
- Cross-platform binary builds (x86_64/aarch64, Linux/macOS) attached to GitHub Releases
- CycloneDX SBOM generation in release workflow
- 5 new per-profile campaign configs (humanoid, quadruped, hand, mobile manipulator, smoke test)
- Streaming SHA-256 command hash (`sha256_hex_json`) to eliminate intermediate Vec allocation
- Bridge P4 acceleration check integration test

### Fixed
- Bridge always passed None for previous_joints, permanently disabling P4 acceleration check on Unix socket path
- Serve handler sequence counter stored before validation succeeded (TOCTOU race); replaced with compare-exchange loop
- Serve handler previous_joints not updated on validation error, causing state drift
- EnvironmentConfig warning_temperature_c never validated (NaN caused division-by-zero)
- EnvironmentConfig critical_battery_pct NaN slipped through ordering check
- EnvironmentConfig max_latency_ms finiteness checked after use in comparison
- Bridge stats.lock().unwrap() without poison recovery
- All clippy warnings resolved across all 6 crates
- Bridge OOM via unbounded read_line (P0: malicious client could send gigabytes without newline)
- Constant-time token comparison leaked token length via timing side channel (P1)
- Digital twin mutex poisoning silently ignored in health endpoint and validate handler
- Audit logger open_file missing O_APPEND, breaking L4 immutability invariant under concurrent writes
- `read_last_line` performed O(n) syscalls scanning backward byte-by-byte; now reads last 128 KiB in one read
- `--no-verify` removed from all `cargo publish` commands to catch packaging misconfigurations

### Changed
- Campaign runner BUILTIN_PROFILES expanded from 13 to 34
- run_15m_campaign.sh episode distribution updated for 34 profiles
- README reorganized with table of contents and collapsible sections
- CI workflow: added fail-fast: false, --workspace flags, RUSTFLAGS
- Release workflow: added latest tag automation, preflight gate, binary builds, and SBOM
- ValidatorConfig stores profile_name, profile_hash, and signer_kid as Arc<str> to reduce hot-path allocations
- Dockerfile runs as non-root user (UID 1000), pins huggingface_hub version
- `--auth-token` CLI argument hidden from --help output (prefer --auth-token-file or env var)
- Production serve router uses `into_make_service_with_connect_info` for real client IP extraction

## [0.0.2] - 2026-04-13

### Added
- 128 comprehensive doc-tests across all 6 crates
- Crate-level `//!` documentation for docs.rs rendering
- `#![forbid(unsafe_code)]` enforced in all crates
- 8 new robot profiles: ABB GoFa, Kinova Gen3, KUKA iiwa14, Shadow Hand, Boston Dynamics Spot, Unitree G1, Unitree H1, and 4 adversarial test profiles
- Environmental awareness checks (P21-P25): terrain incline, actuator temperature, battery state, communication latency, emergency stop
- Manipulation safety checks (P11-P14): end-effector force, grasp force, payload, force rate
- Locomotion safety checks (P15-P20): velocity, foot clearance, step length, heading rate, ground reaction, friction cone
- ISO 15066 human-robot force limit checking
- URDF parser with forward kinematics for zero-trust self-collision
- Signed sensor data module for cryptographic sensor attestation
- Runtime threat scoring engine (5 behavioral detectors)
- Digital twin divergence detection
- Incident response automation pipeline
- Intent-to-operations pipeline with templates
- Proof package generation with Clopper-Pearson confidence bounds
- Audit log replication with Merkle root witnesses
- Multi-robot coordination monitor with workspace partitioning
- Simulation campaign reporter with SIL rating estimation
- CNC tending cycle state machine
- `invariant serve` embedded Trust Plane server with HTTP + Unix socket modes
- `invariant adversarial` comprehensive adversarial test suite
- `invariant compliance` standards mapping report generator
- `invariant transfer` sim-to-real transfer validation
- `invariant verify-self` binary integrity verification
- `invariant verify-package` proof package verification
- `invariant audit-gaps` sequence gap detection
- `invariant intent` signed PCA generation from templates
- `invariant bench` WCET latency benchmarking
- `invariant profile` management subcommands
- GitHub Actions CI (test + clippy + fmt) and release pipeline

### Changed
- Workspace metadata now includes keywords, categories, homepage, and documentation for crates.io

### Fixed
- Removed crate-wide `#[allow(dead_code)]` in favor of targeted annotations
- Removed single `unsafe` block (volatile write in zeroizing wrapper)

## [0.0.1] - 2026-04-04

### Added
- Initial release: cryptographic command-validation firewall for AI-controlled robots
- 6 physics checks (P1-P10), PIC authority chain, Ed25519 signing
- Validator pipeline producing signed verdicts and actuation commands
- Watchdog heartbeat monitor with safe-stop generation
- Append-only signed JSONL audit logger with hash chain integrity
- Differential validation (IEC 61508 dual-channel pattern)
- CLI with validate, audit, verify, inspect, eval, diff, campaign, keygen subcommands
- Simulation harness with dry-run campaigns and Isaac Lab bridge
- Trace evaluation engine with safety/completeness/regression presets
- Adversarial testing framework (protocol, system, cognitive attacks)
- 4 built-in robot profiles (humanoid, Franka Panda, quadruped, UR10)
- MIT license

## Pre-unification history (biosynthesis)

The `invariant-biosynthesis` source repo was at `0.0.1` before unification
and shipped these capabilities (preserved verbatim in
`crates/invariant-biosynthesis/`):

- Synthesis bundle schema (`SynthesisBundle`) with DNA / peptide /
  chemical / protocol payloads.
- D1–D10 DNA invariants, P1–P10 peptide invariants, C1–C10 chemical
  invariants, plus homology, molecule, protocol, and stateful checks.
- Hazard screening framework with pluggable databases.
- BSL2 / BSL3 / BSL4 profile gating.
- Attestation primitives for HSM-backed key signing.
- Bio-specific intent templates (`synthesize_dna_fragment`,
  `run_peptide_coupling`, `dispense_reagent`, …).
- CLI with validate, audit, verify, inspect, eval, differential, intent,
  campaign, keygen, adversarial subcommands (`invariant-bio` binary).
