# Invariant

**A cryptographic command-validation firewall for AI-controlled physical systems.**

Invariant sits between an AI policy and physical actuators. It rejects commands
that violate a signed, deterministic safety profile and records signed verdicts
in a tamper-evident audit log.

The workspace currently supports:

- **Robotics:** motion validation, URDF kinematics, collaborative-robot guards,
  sensor attestation, and multi-robot coordination.
- **Biosynthesis:** validation for DNA, peptide, chemical, and lab-protocol
  synthesis, including hazard screening and biosafety-level profile gates.

Shared protocol, key, audit, simulation, evaluation, and fuzzing components live
in the Rust workspace. Authority-chain invariants are proved in Lean under
[`formal/`](formal/).

## Install

```sh
cargo install invariant-firewall
```

This installs the `invariant` executable. Run `invariant --help` or
`invariant <domain> --help` to see all commands.

## Examples

Generate an operator key and validate a robotics command:

```sh
invariant keys generate --kid alice --output alice.key

invariant robotics validate \
  --profile profiles/robotics/ur10e_cnc_tending.json \
  --command cmd.json \
  --key alice.key
```

With a CLI built with `--features os-keyring`, `keys generate --store
os-keyring` keeps the secret in the OS credential manager and writes only
the public key to `--output`.

The production signing commands — `robotics validate`, `serve`,
`intent`, `profile sign` and `assemble` — can sign with a key that never
sits in a file: `--key-store os-keyring --key alice.pub.json` (the public
file selects and checks the keyring entry), `--key-store tpm --key
alice.tpm.json`, or `--key-store yubihsm --key hsm.json --key-id alice`
(CLI features `os-keyring`, `tpm`, `yubihsm`). `validate --mode forge` and
`serve --trust-plane` self-sign authority chains and still need a file
key. The test harnesses (`bench`, `adversarial`, `differential`) read key
files only.

`keys generate --store tpm --tpm-pcrs 0,2,4,7` also binds the sealed key
to boot state: it only unseals while those SHA-256 PCRs (firmware, option
ROMs, bootloader, Secure Boot) hold their values from seal time. A
firmware or bootloader update locks the key, so keep a backup to re-seal
from.

To survive updates instead, seal under an offline ECDSA P-256 *policy
authority*; the key then opens under any PCR policy the authority signs
for that key (each sealed key has its own `policyRef`, so one authority
can serve many keys without a signature for one opening another).
The TPM verifies the signature; the authority's secret never touches the
machine:

```sh
invariant keys generate --kid op --output op.tpm.json --store tpm \
  --tpm-policy-authority authority.pub.pem
# after each firmware / bootloader change, on the machine:
invariant keys tpm-policy --sealed op.tpm.json --pcrs 0,2,4,7 --output policy.bin
openssl dgst -sha256 -sign authority.pem -out policy.sig policy.bin
invariant keys tpm-authorize --sealed op.tpm.json --pcrs 0,2,4,7 \
  --signature policy.sig
```

Validate a biosynthesis bundle:

```sh
invariant biosynthesis validate \
  --bundle bundle.json \
  --profile profiles/biosynthesis/university_bsl2_dna.json \
  --hazard-db hazards.json \
  --hazard-db-issuer-pub issuer.pub
```

Score a homology engine against the acceptance gate on your own labeled
panel (the curated reference set is not shipped). The gate checks the 95%
Clopper–Pearson upper bounds, not the point estimates, so with zero errors
it needs at least 29,956 positives and 2,995 negatives. Exit 0 means the
gate is met:

```sh
invariant biosynthesis calibrate-homology --panel panel.json --engine kmer
# CLI feature `hmmer`, needs phmmer:
invariant biosynthesis calibrate-homology --panel panel.json --engine hmmer
```

Inspect a biosynthesis profile:

```sh
invariant biosynthesis inspect \
  --profile profiles/biosynthesis/industry_peptide.json
```

Publish an audit log's Merkle root to an external witness that countersigns
its response (plain `http://`; terminate TLS at a sidecar):

```sh
invariant robotics audit witness \
  --log audit.jsonl \
  --url http://witness.internal:8080/v1/witness \
  --receiver-key witness.pub
```

Built-in profiles and sample inputs are in [`profiles/`](profiles/) and
[`examples/`](examples/).

## Verification status

| What | Where |
|---|---|
| 15M-episode campaign plan: all 106 scenario IDs covered (generators or out-of-band harnesses), enforced by a test | [`docs/scenario-id-map.md`](docs/scenario-id-map.md) |
| Differential fuzzing: 50,000 adversarial commands through the Rust validator and an independent Python reference must agree | [`fuzz/reference/`](fuzz/reference/) |
| Wire-shape attacks (grammar fuzzing, type confusion) and libFuzzer targets | [`fuzz/README.md`](fuzz/README.md) |
| Audit replication to S3 (SigV4, resume from a sidecar object) tested against MinIO | [`crates/invariant-core/tests/s3_minio.rs`](crates/invariant-core/tests/s3_minio.rs) |
| Key stores beyond files: OS keyring (real Keychain / keyutils), YubiHSM (MockHSM), TPM 2.0 sealed seed, optionally bound to boot-state PCRs (two `swtpm` instances), each an opt-in feature | [`crates/invariant-core/src/keys/`](crates/invariant-core/src/keys/) |
| Authority-chain invariants proved in Lean 4 | [`formal/`](formal/) |

## Develop

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
python3 -m pytest fuzz/reference isaac/tests   # needs pytest
```

The N-05 differential test (`cargo test -p invariant-fuzz --test
n05_differential`) runs the Python reference, so it needs `python3` on
`PATH`; it is skipped locally without it and required in CI.

The S3 replication test needs a live S3-compatible store; see the header
of [`crates/invariant-core/tests/s3_minio.rs`](crates/invariant-core/tests/s3_minio.rs)
for the MinIO command, then run it with
`--features replication-integration`.

The main crates are:

- `invariant-protocol`: shared protocol core and validation traits
- `invariant-robotics`: robotics validation
- `invariant-biosynthesis`: biosynthesis validation
- `invariant-firewall`: unified CLI

See the [robotics spec](docs/robotics/spec.md),
[biosynthesis spec](docs/biosynthesis/spec.md),
[protocol documentation](docs/pca-chain-envelope.md), and
[threat model](docs/threat-model.md) for design details.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes. Report
security issues as described in [SECURITY.md](SECURITY.md).

Invariant is licensed under the [MIT License](LICENSE).
