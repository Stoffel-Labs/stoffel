# Changelog

All notable changes to the Stoffel crates are tracked here.

## [0.2.0] - Unreleased

Everything since 0.1.x, including what `0.2.0-alpha.1` (2026-11-17) already shipped.

#### Added

- Added `stoffel start-mesh`, `stoffel stop-mesh` and `stoffel run --mesh`: start a named standing mesh of local MPC parties once and run any number of executions on it, including in parallel.
- Added `StandingMesh`, `StandingAdmitter` and `run_on_standing_mesh` to the SDK's `stoffel::node`, and `vm::execute_on_standing_mesh`.
- Standing nodes record each execution's VM return when `STOFFEL_STANDING_RESULT_DIR` is set, why an execution failed there, and report node readiness through marker files.
- Added open executions on standing nodes, for clients nobody registered: `--allow-open-admission` (also on `stoffel start-mesh`) lets a node run them, `stoffel run-node --client` joins one like any other, with any certificate the coordinator accepts, and `run_on_standing_mesh_with_admission` drives one from the SDK.
- One-off nodes run open executions too: with `--allow-open-admission` and no `--expected-clients`, a node takes the client slots from the execution its coordinator publishes and learns the clients once they have joined. `docker/entrypoint.sh` sets the flag for `STOFFEL_ALLOW_OPEN_ADMISSION=true`.
- `stoffel run-node --client` takes a range of client slots too: `--client-slot 1-5` asks for the lowest free slot from 1 to 5. The program fixes what a slot sends and receives; all slots of a range have to take the same inputs, or all be output-only, and may have different outputs. `--client-slot` is now required, also with `--raw-client-io`; it is no longer guessed from the number of inputs and outputs.
- Added party-direct inputs: with `stoffel coord-ctl submit --direct-inputs` (and `--client-grace-period <seconds>`, 30 by default), clients send their inputs straight to the parties through the backend's client input protocol, under either admission policy and with or without optional clients. A client gives the parties' client listeners with `--client-transport-servers`; a pre-registered one leaves out `--off-chain-coord` and never contacts the coordinator, and the parties tell it its slot. The parties wait for the clients for that grace period and agree on which clients reached them all: a missing required client aborts the execution, a missing optional one is left out. Any one party can leave a client out this way, without learning its inputs.
- A pre-registered client of `stoffel run-node --client` no longer names a slot: its certificate does, and `--client-slot` and `--optional-slot` are refused for a pre-registered execution. They are for open executions only.
- `stoffel run-node --client --submit-only` leaves once the inputs are submitted, and `--outputs-only` fetches the outputs later, with the same certificate; the coordinator knows its slot. Without either, a client still does both in one run.
- Added durable storage on standing nodes: `stoffel coord-ctl submit --tenant-id` (and `--storage-instance-id`) runs an execution on local storage that stays after it, `stoffel coord-ctl list-tenants` and `list-storage-scopes` show what exists, and the coordinator image keeps that list in `--storage-catalog`. `--local-store` is no longer deleted when a standing node starts; only what executions without a tenant left there is.
- Added `--cohort-ca-root`: nodes, clients, operators and the coordinator image then require certificates issued under the cohort's CA root, in addition to the pinned keys, and dial each other by DNS name. Any deployment that is not all loopback must now pass it or `--allow-self-signed-cohort`; the SDK's `OffChainClientConfig` and `OffChainServerConfig` have matching settings.
- Changed the WASM client for coordinator 0.3.0: signed requests name the server and session they are for, masked inputs are submitted with a signature the nodes check (`masked_inputs_message`, `sign`), and `verify_outputs` checks the nodes' signatures on output shares.
- Added optional clients: a program reads a pool of clients apart from its required ones through `OptionalClientStore` (`get_number_clients`, `take_share`, `take_share_bool`, `take_share_fixed`), and the operator sets the pool's size and connection window with `stoffel coord-ctl submit --optional-clients <n> --optional-window <seconds>` (`--optional-inputs`, `--optional-client <slot>=<cert>`). An execution runs with the optional clients that connected within the window. Clients join the pool with `stoffel run-node --client --optional-slot`, numbered from 0 apart from `--client-slot`. Program manifests record the optional clients' inputs in a trailing section that programs without optional clients do not have, so their bytes and program IDs are unchanged.
- Added `--browser-audience` to standing nodes and the coordinator wrapper: the `host[:port]` browsers dial, which they sign into every request so that no other server can reuse it.

#### Changed

- Bytecode format version 12: the compiler's preprocessing demand now counts secret comparisons, equality tests and secret divisions per operand width (`PreprocessingDemand::secret_ops`), scaled by loop trip counts like triples. `stoffel run-node` declares them before one-off preprocessing, and a one-off execution with a preprocessing store generates their material (PreMulC bundles at each width, inverse pairs, random bits and integers) after activating the store's bundle, which only carries the four generic pools. The material is then made in the preprocessing phase instead of on first use in the middle of execution, so `EXEC_SECS` no longer includes it once mpc-protocols' LTZ/FpDiv pool check stops counting bundle-generation triples as online draws; until then each such operation still tops up online. A comparison no longer marks the whole demand `dynamic` (which gave every pool 8x headroom) unless its operand type is unknown. Standing nodes refuse programs with secret comparisons or division, which the standing reservoir cannot serve, instead of failing mid-execution. Existing `.stflb` files must be recompiled.
- Updated `stoffelcrypto` to `0.1.2` and the coordinator to `0.3.0`, aligning the workspace's exact dependency pins (including `tokio` 1.46.1) with `stoffelcrypto`'s.
- Removed the bootnode, program sync and the discovery token: parties form their mesh from the node roster the coordinator serves, dialing the addresses in `--peers`.
- The coordinator mints every execution's identity and publishes it to the nodes; `stoffel coord-ctl` submits executions, replacing the standing control directory. `StandingAdmitter` submits to the mesh's coordinator as its operator.
- The SDK's `ServerBuilder` loses `bootstrap` and `party_certificates`, and `OffChainServerConfig` requires `coordinator_cert` and loses `execution_id`; generated apps follow.
- Client slots must be `0..k` without gaps, as the coordinator requires.
- The `stoffel-run` and `stoffel-coord-ctl` binaries are now subcommands of the `stoffel` CLI: `stoffel run-node` (one MPC party, client, or local run; same flags) and `stoffel coord-ctl` (submit or abort an execution). The Docker images ship one `/app/stoffel` binary.
- The `stoffel-vm-runner` crate is merged into `stoffel-rust-sdk` as `stoffel::node` (`LocalCoordinatorRunner`, the execution stream, returned shares, and the node driver) and is no longer published. `STOFFEL_RUN_BIN` keeps its name and now names a `stoffel` binary; `stoffel run --local`, `dev` and `test --local` run their parties from the `stoffel` executable itself.
- `install.sh` installs only `stoffel`; `--runner-only` and `--component` are gone, and the `stoffel-run-v*` and `stoffel-vm-runner` release workflows are deleted.
- The Docker image no longer falls back to its bundled coordinator certificate: `docker/entrypoint.sh` requires `STOFFEL_COORD_CERT` for parties and clients, and refuses the bundled `/app/ids/server_cert.crt`, whose private key is in this repository, unless `STOFFEL_ALLOW_FIXTURE_COORD_CERT=true` marks a local development setup. The repository's compose files set both.

#### Fixed

- Input shares from the coordinator that do not match a client's reservations now fail that run instead of exiting the whole node process, so one bad client can no longer stop other runs on a standing node.
- Serializing a program now writes function labels in a stable order, so the same program always gets the same content address.
- Preprocessing material can no longer serve two executions through `--preproc-store`: the parties agree on their inventories, refill them, and remove an execution's whole bundle from the store before using any of it.
- Local coordinator runs passed the curve as `--curve`, which the party driver does not parse, so a party never saw the runner's curve: it took its program manifest's curve (or the default, for a binary without one) and never checked the two against each other. Runs now pass `--mpc-curve`, which the party checks against the manifest.
- The die-with-parent watchdog no longer needs `unsafe`: a party exits once the stdin its runner holds reaches EOF, so a SIGKILLed runner cannot orphan its parties, and a failed stderr write can no longer stop the exit.
- With sparse client slots such as `[0, 2, 3]`, every per-client `ClientStore` read, including `sum_shares*` columns and `client_id_at`, now resolves a client number through the run's slot table, so the same number always names the same client.
- Fixed several ways an authenticated party could stall another party's HoneyBadger computation by flooding shared limits:
  - Reliable broadcast keeps separate candidate quotas for a party's own broadcasts and for payloads it relays, so an unfinished relayed payload no longer blocks the relay's later ones.
  - A broadcaster's RBC sessions are delivered strictly in sequence at every party, so it can't make honest parties disagree about a session by choosing who sees its VAL.
  - A party accepts a VAL only for the next 8 sessions it still has to deliver from that broadcaster, and a VAL that can't take over a relay's copy of its payload is refused, so future sessions can't keep a party from retaining the next one.
  - Each party gets its own 1/n share of the inbound queue, so flooding parties have only their own messages refused.
  - The open retry budget is sized for the whole roster, so senders at their own limit can't take another sender's retry slots.
  - The batch-open registry's shared budgets apply only to shares from other parties, so they can't stop a party from starting its own opens.
  - A party-direct client returns the transport lease of every message it sets aside while waiting for the parties' answers, and bounds what it keeps per party, so one party can't fill the budget the others' answers need.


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

## [stoffel-wasm-client 0.1.0-alpha.1] - 2026-11-17

First published release of `stoffel-wasm-client`, the browser-side private
client I/O crate. Clear client values stay in the browser; mask shares and
encrypted output shares move through the coordinator's browser RPC. One
long-lived `StoffelWasmClient` holds identity, topology, and execution
lifecycle state; per-execution handles sign requests with fresh random
nonces, mask typed inputs (booleans, signed/unsigned integers, fixed-point,
full-width field scalars), and decrypt typed outputs.

`stoffel-wasm-client` releases on its own schedule, independent of the other
workspace crates.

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
