# Changelog

All notable changes to the Stoffel crates are tracked here.

## [0.2.0] - Unreleased

#### Added

- Added `stoffel start-mesh`, `stoffel stop-mesh` and `stoffel run --mesh`: start a named standing mesh of local MPC parties once and run any number of executions on it, including in parallel.
- Added `StandingMesh`, `StandingAdmitter` and `run_on_standing_mesh` to `stoffel-vm-runner`, and `vm::execute_on_standing_mesh` to the SDK.
- Standing nodes record each execution's VM return when `STOFFEL_STANDING_RESULT_DIR` is set, and report bootnode and node readiness through marker files.
- Added open client admission for standing executions: `StandingAdmissionModeV1::Open` (`"admission": "open"`, with no `clients`), `StandingAdmitter::admit_open` and `run_on_standing_mesh_with_admission`. The parties register the program's client slots with the coordinator's `register_open_execution`, native clients bind slots with `associate_client` without being in the client catalog, and the parties read the bound roster with `get_client_admissions` once every slot is bound. Browser clients join with the coordinator's `browser_bind_open_identity`, using their session key as identity. Pre-registered admissions, and their `config_digest`, are unchanged.
- Added `stoffel-run --client --open`: a native client joins an open execution by binding a slot with `associate_client` (`--client-slot`, or the lowest free one) instead of `--client-index`, with a freshly generated identity unless `--cert`/`--key` are given.

#### Changed

- Bytecode format version 12: the compiler's preprocessing demand now counts secret comparisons, equality tests and secret divisions per operand width (`PreprocessingDemand::secret_ops`), scaled by loop trip counts like triples. `stoffel-run` declares them before one-off preprocessing, and a one-off execution with a preprocessing store generates their material (PreMulC bundles at each width, inverse pairs, random bits and integers) after activating the store's bundle, which only carries the four generic pools. The material is then made in the preprocessing phase instead of on first use in the middle of execution, so `EXEC_SECS` no longer includes it. A comparison no longer marks the whole demand `dynamic` (which gave every pool 8x headroom) unless its operand type is unknown. Standing admission refuses programs with secret comparisons or division, which the standing reservoir cannot serve, instead of failing mid-execution. Existing `.stflb` files must be recompiled.
- Track mpc-protocols' `security` branch, which derives random-integer masks per operation from PRSS instead of a shared pool. StoffelVM no longer generates, stores or agrees on random integers: the bytecode manifest drops `PreprocessingDemand::prandints` (format version 12 changes layout accordingly, so `.stflb` files compiled earlier must be recompiled), the preprocessing store and the standing agreement drop `prand_int` (store tag 3 is retired, so stores and agreement messages from earlier versions are not compatible), `Share.random_int` draws its shares from PRSS, and every preprocessing path ends with the node's PRSS keys installed. `serde` is pinned to `1.0.230`, since `1.0.229` was yanked.
- The coordinator wrapper serves the coordinator's `CoordinatorAdmissionRPC` module, and the coordinator is pinned to `feature/open-admission-hardening` (`9273889`, Stoffel-Labs/stoffel-mpc-coordinator#29), which adds open admission for native and browser clients on top of the previously pinned hardening revision.
- Updated `stoffelcrypto` to `0.1.2` and the coordinator to the published `0.2.1` crates, aligning the workspace's exact dependency pins (including `tokio` 1.46.1) with `stoffelcrypto`'s.
- The standing leader waits for its bootnode to listen instead of sleeping before joining.

#### Fixed

- Serializing a program now writes function labels in a stable order, so the same program always gets the same content address.
- Standing control commands published by several processes at once can no longer replace one another.


#### Added

- Added compiler and VM measurement coverage for AES/CTR/CBC MPC round counts, full-unroll correctness, and regression cases around batching, public-gate folding, and secret-multiplication preservation.

#### Changed

- Updated `stoffelcrypto` to `0.1.2` and retained `stoffelnet` `0.1.1`, with matching AVSS share verification and timestamped share-store support.
- Reworked resolved bytecode handling with operand validation, compact resolved operands, resolved function headers, and improved constant/label/function metadata resolution.
- Improved `-O3` MPC optimization substantially: batched independent `Share.batch_mul` calls, cross-block CTR scheduling, constant branch folding, public-gate folding, bounded multi-return inlining, loop vectorization, and faster dependency tracking.
- Reduced AES-family MPC round counts in the tracked examples while preserving NIST/equivalence checks, including AES `-O3` from 3306 to 296 rounds, CTR `-O3` from 4774 to 418 rounds, and CBC `-O3` from 22876 to 1061 rounds across the optimizer and example updates.
- Updated MPC examples to use `add_constant` in place of `add_scalar` for clearer API semantics.

#### Fixed

- Fixed non-hermetic compiler optimization budgets that could leak through process-global environment variables across tests or concurrent compiles.
- Fixed full-unroll AES/CTR/CBC miscompiles caused by incomplete dependency modeling for in-place mutators, indexed writes, and field writes.
- Fixed `Share.batch_mul` fusion cases that could pass nested arrays to runtime scalar-share extraction by flattening nested operands and restoring result shape safely.
- Fixed public secret-multiplication batching edge cases by localizing provably public operands to local `mul_scalar` operations where appropriate.
- Fixed AVSS runner preprocessing so it no longer depends on receiving a client input.
- Fixed MPC runtime cloning so independent clones preserve client-store counts.

## [0.1.3] - 2026-10-08

### Added

- `stoffel init` now creates a deployment-shaped Rust application with typed bindings, separate participant-client, coordinator, and MPC-node binaries, tests, local launcher scripts, and a Docker Compose stack around one compiled bytecode artifact.
- Added `ServerBuilder::advertise` so NAT and port-mapped deployments can advertise a peer-reachable node address separately from their bind address.
- Added `stoffel doc` (alias `docs`), which generates static, self-contained HTML API documentation with client-side search from `.stfl` docstrings: for the current project, for loose files or directories, or for the embedded standard library with `--std`. `--check` and `--deny-missing` report coverage and doc lint findings without writing files, `--include-private` shows `_private` items, and `--open` opens the result in a browser.
- `stoffel doc --format markdown` writes Mintlify-compatible MDX pages instead of HTML, with `ResponseField` arguments, `<Info>`/`<Note>`/`<Warning>` callouts for MPC cost, notes and deprecations, a card overview page, and a `navigation.json` group for `docs.json`. Links are root-relative, using `--base-path` or a base path detected from the nearest `docs.json`/`mint.json`.
- Added `"""docstrings"""` to StoffelLang. They are accepted as the first item of a module, `def`, `builtin` declaration, `builtin object`, `object`, `enum` or type declaration, use Google-style sections (`Args:`, `Returns:`, `Raises:`, `Examples:`, `Note:`, `See Also:`, `Deprecated:`) plus a Stoffel `MPC:` section, and never change the generated bytecode.
- Added the `stoffellang::docs` module (extraction, source-spelled signatures, section parsing, alias resolution, lint and coverage) and its unstable re-export as `stoffel::docs` in the Rust SDK.
- Documented every standard-library builtin in `stdlib/std/*.stfl`; a stoffellang test now fails if a stdlib item is undocumented or has doc lint findings.

### Changed

- Bumped the release-scoped Stoffel workspace crates to `0.1.3`, including generated project pins for `stoffel-rust-sdk`, `stoffel-bindgen`, and `stoffel-vm-runner`.
- SDK topology validation and summaries are now backend-aware: AVSS accepts `N >= 3T + 1`, while HoneyBadger keeps the conservative SDK deployment floor `N >= 4T + 1`; configuration errors identify the selected backend and formula.
- The README builtin list now points at `stoffel doc --std` and keeps only the VM-internal builtins that have no `.stfl` declaration.
- Bumped `stoffelcrypto` (mpc-protocols) to `0.1.1` and `stoffelnet` to `0.1.1` across the workspace and coordinator wrapper. `stoffelmpc-network` follows to `0.1.1` via the lockfile. `stoffel-mpc-coordinator-shared` and `stoffel-mpc-coordinator-off-chain` remain on `0.1.0`.
- Adapted the AVSS engine to the `stoffelcrypto` 0.1.1 API: `verify_feldman` now takes an `expected_id`, and the AVSS share store values carry a receive timestamp alongside the shares. Existing verification semantics are preserved by binding shares to their own embedded evaluation id.

### Fixed

- Generated Docker Compose deployments now reach input readiness by validating uploaded bytecode with the canonical program ID, avoiding circular node-health startup waits, and advertising routable node addresses.
- Fixed the lexer hanging on an escape or end of file inside an unterminated string, and silently joining lines when a plain string contained a raw newline; both are now "Unterminated string literal" errors at the opening quote.
- `stoffel test` and entry selection no longer treat a `def` written inside a docstring as a declared function.

## [0.1.2] - 2026-09-03

### Added

- Added tag-driven crates.io release automation for `stoffel-bindgen`.
- Added keyless Sigstore signing, verification, checksums, and release bundles for published crates and CLI/runner archives.

### Changed

- Bumped the release-scoped Stoffel workspace crates to `0.1.2` and updated their internal path dependency requirements to the same exact version.
- Exact-pinned direct normal, development, and build dependencies across the workspace and coordinator wrapper for reproducible resolution.
- Kept independently released Stoffel dependencies on their published `0.1.0` versions: `stoffelcrypto`, `stoffelnet`, `stoffelmpc-network`, `stoffel-mpc-coordinator-shared`, and `stoffel-mpc-coordinator-off-chain`.
- Updated generated Rust project manifests to exact-pin `stoffel-rust-sdk` and `stoffel-bindgen` at `0.1.2`.

### Fixed

- Pinned `num-bigint` to the non-yanked `0.4.6` release so new package resolutions remain publishable.
- Pinned `tinyvec` to `1.11.0` so generated Rust projects avoid the broken `1.13.0` alloc-only build selected through `quinn-proto`.

## [0.1.1] - 2026-07-03

### PR #67 - runner release and install updates

#### Added

- Added a release workflow for standalone `stoffel-run` binaries and extended `install.sh` with runner-only installation via `--runner-only` or `--component runner`.

#### Changed

- Changed the Rust SDK runner lookup to resolve `stoffel-run` from `PATH` instead of assuming Cargo's bin directory.
- Updated runner release targets and prebuilt target listings to publish macOS `arm64` binaries only.

## [0.1.0] - 2026-06-22

### Added

- Initial 0.1.0 crate release metadata for the Stoffel VM runtime, shared VM types, compiler, SDK, CLI, and binding generator crates.
- Documented the current CLI, SDK, VM runner, MPC, AVSS, and FFI workflows in the repository README.

### Notes

- `stoffel-bindgen` is currently marked `publish = false`; the `stoffel` CLI crate is published for `cargo install stoffel` and also released as a GitHub binary artifact.
- Publish order for the initial crate release is `stoffel-vm-types`, `stoffellang`, `stoffel-vm`, `stoffel-vm-runner`, `stoffel-rust-sdk`, then downstream binary artifacts such as the `stoffel` CLI.
