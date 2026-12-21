# Stoffel
[![GitHub License](https://img.shields.io/github/license/Stoffel-Labs/stoffel)](LICENSE)
[![Static Badge](https://img.shields.io/badge/docs-stoffel-%23FDC448)](https://docs.stoffelmpc.com)
[![Static Badge](https://img.shields.io/badge/built%20by-Stoffel%20Labs-%232D39E0)](https://stoffelmpc.com)



Stoffel is a toolchain for writing, compiling, and running programs that compute
over private data using secure Multi-Party Computation (MPC). You write ordinary
looking code, mark the values that must stay secret, and Stoffel compiles and
executes it so that no single party ever sees the secret inputs in the clear.

This repository is the Stoffel monorepo. It contains everything from the
language and compiler down to the runtime and the networking/MPC layer:

| Product | Crate | What it is |
|---------|-------|------------|
| **Stoffel CLI** | `crates/stoffel-cli` | The Cargo-like `stoffel` command for creating, building, and running MPC projects |
| **StoffelLang** | `crates/stoffel-lang` | The `stoffel` language compiler (`.stfl` → `.stflb` bytecode) |
| **Stoffel SDK** | `crates/stoffel-rust-sdk` | The Rust SDK (`stoffel` crate) for embedding compilation, execution, and MPC config in apps |
| **Stoffel VM** | `crates/stoffel-vm` | The register-based VM runtime, networking, and MPC backends (HoneyBadger, AVSS), plus the C FFI |

Supporting crates:

- `crates/stoffel-vm-types`: shared VM types, the instruction set, runtime `Value`s, and the compiled bytecode format
- `crates/stoffel-bindgen`: build-time generation of typed Rust bindings for Stoffel programs
- `include/`: the public C header and FFI notes for embedding the VM from C-compatible environments

```
StoffelLang source (.stfl)
        │  stoffel build / stoffel-lang
        ▼
Compiled bytecode (.stflb)        ← stoffel-vm-types::compiled_binary
        │  stoffel run / stoffel run-node / Stoffel SDK
        ▼
Stoffel VM  ── local execution  (clear or simulated MPC)
            └─ distributed MPC  (HoneyBadger / AVSS over QUIC)
```

## Installation

Install the released Stoffel CLI with the installer:

```bash
curl -fsSL https://get.stoffelmpc.com | sh
```

The installer places `stoffel` in `~/.local/bin` by default. Add it to your shell path if needed:

```bash
export PATH="$HOME/.local/bin:$PATH"
stoffel --help
```

Create and run a project:

```bash
stoffel init hello-mpc
cd hello-mpc
stoffel run --input a=40 --input b=2
```

> **Runner caveat:** local runs need the `stoffel run-node` MPC runner. The installer
> drops it next to `stoffel`, and the CLI discovers it automatically. If you
> installed `stoffel` another way, Stoffel also looks for `stoffel run-node` on your
> `PATH` (e.g. after `cargo install stoffel-cli`), or
> you can point at a specific binary with `--runner <path>` or the
> `STOFFEL_RUN_BIN` environment variable.

To build from source instead, see [Build and Test](#build-and-test).

## Stoffel CLI

The `stoffel` binary is a Cargo-like project CLI built on top of `crates/stoffel-rust-sdk`.
It reads `Stoffel.toml`, defaults to `src/main.stfl`, and writes bytecode to
`target/debug/<package>.stflb` or `target/release/<package>.stflb`.

> **Local runner:** local execution (`stoffel run` without `--network`, and
> `stoffel dev`) drives the `stoffel run-node` MPC runner. Stoffel resolves it in order:
> an explicit `--runner <path>`, the `STOFFEL_RUN_BIN` environment variable, a
> `stoffel run-node` sitting next to the `stoffel` binary (where the installer puts it),
> a `stoffel` on your `PATH` (e.g. via `cargo install stoffel-cli`),
> then a `stoffel` built in the current
> Cargo workspace. See [Build and Test](#build-and-test) to build one from source.

### Create a project

```bash
stoffel init my-lib --lib
stoffel init rust-app --template rust
stoffel init py-app --template python
```

Solidity/EVM project templates (`solidity-foundry`, `solidity-hardhat`) are
planned but not yet available — see [Roadmap](#roadmap).

### Build, check, and inspect

```bash
stoffel build
stoffel check
stoffel compile src/main.stfl -O2 --output target/debug/hello-mpc.stflb
stoffel compile --disassemble target/debug/hello-mpc.stflb
```

`build` and `compile` default to all `src/**/*.stfl` files when no source path is
provided. Use `--output` when compiling a single file.

### Run

```bash
stoffel run target/debug/hello-mpc.stflb --entry main --input a=40 --input b=2
stoffel run --input a=40 --input b=2
stoffel run program.stfl --local --client-input 0=42 --parties 5 --threshold 1
stoffel run program.stfl --local --expected-output-clients 2 --client-output-count 0=1 --client-output-count 1=1
stoffel run target/debug/program.stflb --network --config offchain-client.toml --input x=42
stoffel run target/debug/program.stflb --network --config party-network.toml --connect-timeout-ms 1000
```

`run` accepts `.stfl` source or `.stflb` bytecode. By default it runs through the
local MPC coordinator; `--local` is accepted as an explicit local mode selector.
Use `--client-input SLOT=VALUE` for `ClientStore` input providers, and
`--expected-output-clients N` to declare output-capable local client slots
`0..N-1` for dynamic output loops or output-only runs (this does not synthesize
client inputs). A slot that submits no input needs its output count declared,
with `--client-output-count SLOT=COUNT` or `[mpc.client_output_counts]` in
`Stoffel.toml`: the coordinator admits a client for the inputs it submits and
the outputs it receives, so a slot with neither is not admissible. `--network --config` uses SDK network configuration: an off-chain
client config executes through the coordinator/node RPC path, while a network
config validates and connects to real node addresses.

A manually launched one-shot party takes the coordinator's address and
certificate (`--off-chain-coord`, `--coord-cert`) and the other parties'
addresses (`--peers`). Which parties there are, and the keys they must prove,
come from the roster the coordinator serves, never from the address list. The
local runner supplies these automatically. Compose stacks mount each service's
own private key read-only.

Private results must use `MpcOutput.send_to_client` (or `Share.send_to_client`).
A secret function return is retained as a party-local share and is not implicitly
broadcast to clients. Clients with no declared outputs are input-only unless the
operator explicitly configures output capability. Persistent storage in one-shot
runs is scoped to the program hash; existing unscoped records are not loaded by
other programs.

Coordinator output snapshots preserve protocol party order (lexicographically sorted
certificate SPKI bytes), with empty
`(encapped_key, ciphertext)` byte arrays for parties that have not submitted.
Clients must preserve these positions when decrypting (including the WASM external
HPKE path) so share IDs can be checked against the authenticated sender. Deploy
this coordinator and the rebuilt native/WASM clients together; older clients that
compact snapshots do not implement this validation.

### Run on a standing mesh

A local run starts its own coordinator and parties and stops them afterwards. A
standing mesh keeps one set of parties running, so many runs, including
parallel ones, share it:

```bash
stoffel start-mesh programs --name dev --detach
stoffel run programs/sum.stfl --mesh dev --client-input 0=1 --client-input 1=2 --client-input 1=3 &
stoffel run programs/sum.stfl --mesh dev --client-input 0=10 --client-input 1=20 --client-input 1=30 &
wait
stoffel stop-mesh dev
```

`start-mesh` takes a directory of `.stfl` sources or `.stflb` bytecode, compiled
the same way `stoffel run` compiles them, and starts an in-process coordinator
plus one `stoffel-run --standing-node` process per party (`--parties`,
`--threshold`, default 5 and 1). The programs, and one client identity per
client slot they declare, are fixed while the mesh runs; restart it to change
them. Without `--detach` it runs in the foreground until Ctrl-C. Everything lives
in `$STOFFEL_HOME/meshes/<name>/` (default `~/.stoffel/meshes/<name>/`),
including party logs under `nodes/`; identities and preprocessing persist across
restarts of the same mesh.

`run --mesh <name>` runs one execution and prints the VM return and what each
client slot received. Programs on a mesh run exactly as it loaded them, so they
take `ClientStore` inputs (`--client-input`) rather than named `--input` values.

### Develop with live reload

```bash
stoffel dev --parties 5 --threshold 1 --input a=40 --input b=2
```

`stoffel dev` runs once, watches `Stoffel.toml` and the configured source tree,
then rebuilds and reruns whenever a `.stfl` file or project config changes. Use
`stoffel dev --once` for one-shot behavior, or `--poll-ms <N>` to tune reload latency.

### Test and manage projects

```bash
stoffel test
stoffel test --test selected --verbose
stoffel status --verbose
stoffel doc
stoffel clean
stoffel clean --all
stoffel update --check
stoffel update
```

`status` validates project config, checks detected dependency managers, compiles
configured sources, and reports local MPC network configuration. `doc` generates
HTML API documentation (see [below](#generate-api-documentation)). `clean` removes
the project `target/` directory and Stoffel build cache; `--all` also removes
known ecosystem caches such as `node_modules`, Foundry cache/output, and Python
test caches. `update` checks for CLI/project dependency updates and runs detected
project dependency update commands; use `--check` to inspect without changing files.

### Generate API documentation

```bash
stoffel doc                          # current project -> target/doc
stoffel doc --std --open             # the embedded standard library
stoffel doc src/lib.stfl -o site     # loose files or directories, no Stoffel.toml needed
stoffel doc --check --deny-missing   # coverage and doc lint only; writes nothing
stoffel doc --std --format markdown -o docs/reference/stdlib   # Mintlify MDX pages
```

`stoffel doc` (alias `docs`) renders static, self-contained HTML (with client-side
search) from `"""docstrings"""` on modules, `def`s, objects, enums and types.
`--format markdown` (aliases `md`, `mdx`, `mintlify`) writes Mintlify-compatible
`.mdx` pages instead: `overview.mdx`, one page per module nested by its dotted
name (`std/mpc.mdx`), and a `navigation.json` group to paste into `docs.json`.
Links are root-relative; the base path is detected from the nearest `docs.json`
(or `mint.json`) above the output directory, or set with `--base-path`.
Docstrings use Google-style sections (`Args:`, `Returns:`, `Examples:`, `Note:`,
`See Also:`, `Deprecated:`) plus a Stoffel-specific `MPC:` section for rounds,
triples and what gets revealed. Names starting with `_` are private and hidden
unless `--include-private` is passed. `stoffel clean` removes `target/doc`.

## StoffelLang

StoffelLang (`.stfl`) is the source language compiled by `crates/stoffel-lang`
into Stoffel VM bytecode. It is a Python-flavored, statically typed language: it
uses indentation and `def`, but values carry concrete types and the `secret`
qualifier marks data that must remain private under MPC.

```python
def main(a: secret int64, b: secret int64) -> secret int64:
  return a + b
```

Arithmetic, comparisons, and control flow work transparently on both clear and
`secret` values; the compiler and VM insert the MPC operations needed for secret
operands. Programs interact with the runtime through module-style builtins such
as `Share.*`, `Field.*`, and `Mpc.*` (see [Builtins](#standard-library-builtins)).

Many worked programs live in `crates/stoffel-lang/examples/`, including local
collections/control-flow demos, AES-128 (CTR/CBC/circuit) under MPC, and
threshold ECDSA / certificate-signing flows. See
`crates/stoffel-lang/examples/README.md` for an index.

The compiler can be driven directly (`stoffel compile`) or through the SDK; bump
the binary format version when serialization changes (see
`crates/stoffel-vm-types/src/compiled_binary/`).

## Stoffel SDK (Rust)

`crates/stoffel-rust-sdk` publishes the `stoffel` crate: the library entry point
for embedding Stoffel-Lang compilation, bytecode loading, VM execution, and MPC
participant configuration in Rust applications. The CLI itself is built on it.

```toml
# Cargo.toml
stoffel-rust-sdk = "=0.2.0"
```

```rust
use stoffel::prelude::*;

let result = Stoffel::compile(
    "def main(a: int64, b: int64) -> int64:\n  return a + b",
)?
.with_inputs(&[("a", 42_i64), ("b", 58_i64)])
.execute_clear()?;

assert_eq!(result[0].as_i64(), Some(100));
# Ok::<(), stoffel::Error>(())
```

For local MPC smoke runs, use the same builder and call `execute_local().await`.
This starts real localhost VM parties through `stoffel-vm`'s local coordinator
runner when a built `stoffel` binary is available (its `run-node` subcommand runs each party):

```rust
use stoffel::prelude::*;

# async fn example() -> stoffel::Result<()> {
let result = Stoffel::compile(
    "def main(a: secret int64, b: secret int64) -> int64:\n  var sum: secret int64 = a + b\n  return sum.open()",
)?
.parties(5)
.threshold(1)
.execute_local()
.await?;
# Ok(())
# }
```

When the VM return itself must remain secret, use the opaque-share result API.
It preserves the exact backend serialization held by each compute party and
never compares or reconstructs those payload bytes:

```rust
use stoffel::prelude::*;

# async fn example() -> stoffel::Result<()> {
let result = Stoffel::compile(
    "def main() -> secret int64:\n  var share: secret int64 = Share.random()\n  return share",
)?
.parties(5)
.threshold(1)
.avss(Curve::Bls12_381)
.execute_local_returning_party_shares()
.await?;

assert_eq!(result.party_outputs.len(), 5);
assert_eq!(result.shares().len(), 5);
# Ok(())
# }
```

The two execution APIs are intentionally disjoint: `execute_local()` accepts a
public VM return, while `execute_local_returning_party_shares()` requires
exactly one secret return share per compute party. A public return passed to the
share API—or a secret return passed to the public API—is reported as an error.
`client_outputs` remains reserved for values explicitly reconstructed with
`send_to_client`; it never contains the party-local VM return shares.

`crates/stoffel-bindgen` complements the SDK by generating typed Rust bindings
for a Stoffel program at build time, so host code can call into compiled
programs with a checked interface.

## Stoffel VM

`stoffel-vm` is a register machine optimized for MPC. The register design keeps
execution predictable and maps cleanly onto optimized runtimes and physical MPC
backends. It supports basic values (integers, booleans, strings, floats) and
complex runtime types (objects, arrays, closures, foreign objects, and secret
shares), and has a closure system with true lexical scoping where functions
capture upvalues from their surrounding environment.

Stoffel supports Rust ⇆ Stoffel FFI out of the box, so you can extend the
runtime with native Rust functions and objects while keeping the execution model
intact. A configurable hook system can intercept instruction execution, register
access, stack events, object/array access, closure creation, and more for
debugging or instrumentation.

HoneyBadger and AVSS MPC backends are built by default. Distributed party runs
select the backend from the compiled `.stflb` program manifest.

### Embedding the VM directly

The most direct low-level use of the runtime is to embed it in a Rust program
and register `VMFunction` values. `VirtualMachine::new()` automatically registers
the standard library and MPC builtins. (Most applications should prefer the SDK
above; this is the raw API.)

```rust
use std::collections::HashMap;

use stoffel_vm::core_types::Value;
use stoffel_vm::core_vm::VirtualMachine;
use stoffel_vm::functions::VMFunction;
use stoffel_vm::instructions::Instruction;

fn main() -> Result<(), String> {
    let mut vm = VirtualMachine::new();

    let hello_world = VMFunction::new(
        "hello_world".to_string(),
        vec![],
        vec![],
        None,
        2,
        vec![
            Instruction::LDI(0, Value::String("Hello, World!".to_string())),
            Instruction::PUSHARG(0),
            Instruction::CALL("print".to_string()),
            Instruction::LDI(1, Value::Unit),
            Instruction::RET(1),
        ],
        HashMap::new(),
    );

    vm.try_register_function(hello_world)?;

    let result = vm.execute("hello_world")?;
    println!("Program returned: {:?}", result);

    Ok(())
}
```

Good places to explore next:

1. `crates/stoffel-vm-types/examples/generate_client_mul_program.rs` — a bytecode-generation example
2. `crates/stoffel-vm/src/tests/vm_mpc_integration.rs` — VM + MPC execution flows
3. `tests/p2p_integration.rs` — QUIC networking coverage

### Instruction Set

**Memory Operations**

- `LD(dest_reg, stack_offset)`: Load a value from the current activation record into a register
- `LDI(dest_reg, value)`: Load an immediate value into a register
- `MOV(dest_reg, src_reg)`: Move a value from one register to another
- `PUSHARG(reg)`: Push a register value as a function argument

**Arithmetic Operations**

- `ADD`, `SUB`, `MUL`, `DIV`, `MOD` `(dest_reg, src1_reg, src2_reg)`

**Bitwise Operations**

- `AND`, `OR`, `XOR` `(dest_reg, src1_reg, src2_reg)`
- `NOT(dest_reg, src_reg)`
- `SHL`, `SHR` `(dest_reg, src_reg, amount_reg)`

**Control Flow**

- `JMP(label)`: Unconditional jump
- `JMPEQ`, `JMPNEQ`, `JMPLT`, `JMPGT` `(label)`: Conditional jumps
- `CMP(reg1, reg2)`: Compare two registers
- `CALL(function_name)`: Call a function
- `RET(reg)`: Return from the current function with the value in a register

### Values

```
Value::I64/I32/I16/I8   — signed integers
Value::U64/U32/U16/U8   — unsigned integers
Value::Float(F64)       — 64-bit floating point
Value::Bool(bool)       — boolean
Value::String(String)   — string
Value::Object(ObjectRef)        — object table reference
Value::Array(ArrayRef)          — array table reference
Value::Foreign(ForeignObjectRef) — foreign object reference
Value::Closure(Arc<Closure>)    — closure with captured environment
Value::Unit                     — unit/void/nil
Value::Share(ShareType, ShareData) — secret-shared value for MPC
```

### Standard Library Builtins

The language-level builtins (`print`, list and string helpers, closures,
`ClientStore`, `MpcOutput`, `LocalStorage`, `Share`, `Field`, `Mpc`, `Rbc`,
`Crypto`, `Bytes` and `Avss`) are declared with docstrings in
`crates/stoffel-lang/stdlib/std/*.stfl`. Browse the generated reference with:

```bash
stoffel doc --std --open
```

**VM-internal builtins.** The VM also registers a few builtins that have no
`.stfl` declaration, so they do not appear in `stoffel doc --std`. The compiler
emits them for object, field and list operations; programs do not call them by
name:

- `create_object`: create an empty object
- `get_field` / `set_field`: read or write an object field or array element
- `get_or_create_array_field`: read an array field, creating it on first use
- `array_length` / `array_push`: array length and append
- `array_concat` / `array_repeat` / `array_equals`: list `+`, `*` and `==`

### Compiled Bytecode

Stoffel ships a portable compiled binary format through
`stoffel-vm-types::compiled_binary::CompiledBinary`. The format uses the magic
bytes `STFL` and round-trips between `VMFunction` definitions and serialized binaries.

```rust
use stoffel_vm_types::compiled_binary::{utils::save_to_file, CompiledBinary};

// Assume `functions: Vec<VMFunction>` already exists.
let binary = CompiledBinary::from_vm_functions(&functions);
save_to_file(&binary, "program.stflb").unwrap();
```

## MPC node (`stoffel run-node`)

`stoffel run-node` executes a compiled Stoffel bytecode file locally or as one
party (or client) of a distributed MPC session. It is a subcommand of the
`stoffel` CLI; the node driver itself lives in the SDK as `stoffel::node`, which
also runs the local coordinator for `stoffel run --local`.

```bash
cargo build --release -p stoffel-cli
cargo run -p stoffel-cli --bin stoffel -- run-node --help
```

Run a compiled program locally (default entry function is `main`):

```bash
./target/release/stoffel run-node path/to/program.stflb
./target/release/stoffel run-node path/to/program.stflb main --trace-instr
```

The coordinator is the trusted party, and it is what decides what runs: it
mints every execution identity itself and publishes each execution down to the
node roster. An operator asks it to run something with `stoffel coord-ctl`,
which prints the identity the coordinator minted:

```bash
./target/release/stoffel coord-ctl submit \
  --coordinator 127.0.0.1:31415 \
  --coord-cert ids/server_cert.crt \
  --cert ids/operator/cert.crt \
  --key ids/operator/key.der \
  --program-file path/to/program.stflb \
  --entry main \
  --client-slots 2:1 \
  --client 0=ids/clients/cert0.crt
# prints: <execution id> <registration nonce>
export STOFFEL_EXECUTION_ID="<the execution id it printed>"
```

Run one party of a 5-party MPC session. Every party is the same shape: it
fetches the node roster from its coordinator over a certificate-pinned link,
installs that roster as its transport's peer allowlist, and dials the addresses
in `--peers` until the mesh is complete. `--peers` is what makes a process a
party; there is no bootstrap process and no leader. A party is published the
execution it runs by its coordinator, so it never names one:

```bash
./target/release/stoffel run-node path/to/program.stflb main \
  --party-id 0 \
  --bind 127.0.0.1:9000 \
  --peers 127.0.0.1:9001,127.0.0.1:9002,127.0.0.1:9003,127.0.0.1:9004 \
  --n-parties 5 \
  --threshold 1 \
  --off-chain-coord 127.0.0.1:31415 \
  --coord-cert ids/server_cert.crt \
  --rpc-bind 127.0.0.1:16180 \
  --cert ids/nodes/cert0.crt \
  --key ids/nodes/key0.der
```

Each of the other four parties runs the same command with its own
`--party-id`, `--bind`, `--rpc-bind`, `--cert`, `--key` and the other four
addresses in `--peers`. Pass every party the full `n - 1` list: a pair is
dialed from one end only, and which end is decided by a digest of the two
certificates, which no operator can read off a config file.

Run in client mode to submit inputs to the party servers. A client is not on
the node roster, so the coordinator publishes it nothing by subscription: the
operator that registered the execution tells its clients which one to join.
Every client is a coordinator client. It pins the coordinator's certificate,
reserves its input indices through that coordinator, and pins each node dial to
a certificate from the roster that coordinator serves — `--servers` supplies
addresses, never identities. So `--off-chain-coord`, `--coord-cert`, `--cert`
and `--key` are all required; the one exception is a pre-registered client of a
party-direct execution (see [Party-direct inputs](#party-direct-inputs)). A
pre-registered client names no slot: its certificate does, and the coordinator
tells it which:

```bash
./target/release/stoffel run-node --client \
  --program path/to/program.stflb \
  --inputs 10,20 \
  --servers 127.0.0.1:16180,127.0.0.1:16181,127.0.0.1:16182,127.0.0.1:16183,127.0.0.1:16184 \
  --n-parties 5 \
  --off-chain-coord 127.0.0.1:31415 \
  --coord-cert ids/server_cert.crt \
  --cert ids/clients/cert0.crt \
  --key ids/clients/key0.der \
  --execution-id "$STOFFEL_EXECUTION_ID"
```

The client submits its inputs and then waits for its outputs. To do this in two
runs, pass `--submit-only` first. Later, run the same command with
`--outputs-only` instead, with the same certificate but without `--inputs`:
the coordinator knows which slot the certificate has.
Submitting still waits until all clients have joined, because the nodes hand
out the input masks only then. Fetching waits for the program to finish, and has to happen while the coordinator still keeps the outputs: 60
seconds after all nodes are done, or on a one-off coordinator for as long as
`run-coord --one-off-output-retention-secs` says.

AVSS output-client mode can reconstruct private field outputs:

```bash
./target/release/stoffel run-node --client \
  --mpc-backend avss \
  --mpc-curve secp256k1 \
  --program path/to/program.stflb \
  --outputs 2 \
  --servers 127.0.0.1:16180,127.0.0.1:16181,127.0.0.1:16182,127.0.0.1:16183,127.0.0.1:16184 \
  --n-parties 5 \
  --off-chain-coord 127.0.0.1:31415 \
  --coord-cert ids/server_cert.crt \
  --cert ids/clients/cert1.crt \
  --key ids/clients/key1.der \
  --execution-id "$STOFFEL_EXECUTION_ID"
```

Notes:

- A party's membership, party count and threshold are the coordinator's node roster, so `--peers` requires `--off-chain-coord` and `--coord-cert`. Membership is the certificate allowlist that roster installs and is enforced per connection by mTLS; there is no shared secret anywhere in the flow
- `--party-id` labels a party's on-disk state. On the wire a party is its rank in the lexicographic order of the roster's certificates, and the join refuses to proceed unless the transport derives the same rank
- A party is published the execution it runs by its coordinator and has no `--execution-id`; its clients are given the identity the coordinator minted, which `stoffel coord-ctl submit` printed. Overlapping runs are separate submissions and get separate identities
- The CLI accepts any file path; this repository conventionally stores compiled fixtures as `.stflb`
- `--mpc-backend` supports `honeybadger` and `avss` for client mode; `.stflb` party runs use the backend recorded in the program manifest and reject conflicting CLI overrides
- `--mpc-curve` supports `bls12-381`, `bn254`, `curve25519`, `ed25519`, `secp256k1`, and `p-256` (`secp256r1`) for AVSS
- Returning a secret share does not open or reconstruct it. Each party emits its exact local backend bytes as `Program returned: share:v1[<type>;<format>;<byte-length>] 0x<hex>`. Party outputs are expected to differ; `LocalPartyOutput::returned_shares()` decodes the record for hashing or sealing. Treat this stdout as secret material. Programs that intentionally need a clear return must call `open()` or `reveal()` explicitly.

### Cohort CA root and endpoint addressing

Coordinator, node RPC and client connections use mutual TLS, and are checked twice. The keys are
always pinned: the coordinator must hold the key of `--coord-cert`, and a node one of the keys in
the coordinator's roster. Independently of that, one of two flags decides which certificates are
accepted, in both directions:

- `--cohort-ca-root <path>` (PEM or DER) names the CA that issues the cohort's certificates. The
  coordinator and the nodes must present certificates issued under it for the DNS name they were
  dialed by, and the coordinator and node RPC listeners accept only peers with certificates issued
  under it.
- `--allow-self-signed-cohort` accepts self-signed certificates. Use it for local development only.

One of them is required, except that a process whose dialed and bound addresses are all loopback
defaults to accepting self-signed certificates. `stoffel run-node`, `stoffel coord-ctl`,
`run-coord` and the coordinator image take the same flags; `docker/entrypoint.sh` reads
`STOFFEL_COHORT_CA_ROOT` and `STOFFEL_ALLOW_SELF_SIGNED_COHORT`; the SDK's `OffChainClientConfig`
and `OffChainServerConfig` have matching builder methods.

The container pins the coordinator named by `STOFFEL_COORD_CERT`, which is required. The image's
bundled `/app/ids/server_cert.crt` is a development fixture whose private key is in this repository,
so `docker/entrypoint.sh` refuses it unless `STOFFEL_ALLOW_FIXTURE_COORD_CERT=true` is set; outside
local development, give the coordinator its own identity.

With `--cohort-ca-root`, address the coordinator and nodes (`--off-chain-coord`, `--servers`) by
DNS name, for example `--servers party-0.cohort.example:16180,...`. IP addresses are accepted only
together with self-signed certificates, because cohort certificates name their servers by DNS
name. Bind addresses (`--bind`, `--rpc-bind`) stay IP addresses. The party mesh and browser
listeners are unaffected.

## Docker Flows

The API/coordinator topology is runnable with the reserve-index compose stack.
The coordinator mints the execution identity, so the coordinator comes up first,
an operator submits the execution, and the identity it prints is handed to the
client services:

```bash
docker compose -f docker-compose.coordinator.reserve-index.yml up -d --build coordinator
docker compose -f docker-compose.coordinator.reserve-index.yml run --rm --no-deps \
  --entrypoint /app/stoffel party0 coord-ctl submit \
  --coordinator coordinator:31415 \
  --coord-cert /app/ids/server_cert.crt --allow-self-signed-cohort \
  --cert /app/ids/operator/cert.crt --key /app/ids/operator/key.der \
  --program-file /app/programs/client_sub_order.stflb --entry main \
  --client-slots 1:1,1:1 --open-admission
export STOFFEL_EXECUTION_ID="<the execution id it printed>"
docker compose -f docker-compose.coordinator.reserve-index.yml up --build
```

`docker/test-coordinator-reserve-index.sh` runs exactly that sequence end to end.

That coordinator path runs through the HoneyBadger/BLS12-381 VM path. The AVSS compose stack is separate and covers AVSS curves and local share storage. Its `registrar` service submits the packaged program itself, so the stack completes on a plain `up`:

```bash
docker compose -f docker-compose.avss.yml up --build
```

`docker-compose.avss.yml` mounts a per-party local data volume and forwards `STOFFEL_LOCAL_STORE` to `stoffel run-node`.

### Peer RTT emulation

The normal, benchmark, and standing-concurrency Compose stacks can emulate a
global peer-network RTT plus extra latency on selected parties. Values are
non-negative integer milliseconds:

```bash
NET_RTT_MS=80 \
PARTY3_EXTRA_RTT_MS=220 \
docker compose up --build
```

Every party-to-party pair receives `NET_RTT_MS`. A party's extra RTT is added
to every pair containing that party, so the resulting pairwise RTT is
approximately:

```text
global RTT + source party extra RTT + destination party extra RTT
```

In the example above, party 0 to party 1 is approximately 80 ms while party 0
to party 3 is approximately 300 ms. Multiple slow parties compose naturally;
with `PARTY2_EXTRA_RTT_MS=40` and `PARTY4_EXTRA_RTT_MS=160`, party 2 to party 4
receives the global RTT plus another 200 ms. `PARTY0_EXTRA_RTT_MS` through
`PARTY4_EXTRA_RTT_MS` are available in each stack.

The shaper selects only the five fixed party IPs. Coordinator, client, and
other container traffic remains unshaped, which keeps a slow-party experiment
focused on the MPC peer mesh. The existing `NET_LOSS` (percent) and
`NET_BANDWIDTH` (Mbit/s) controls remain whole-network egress controls. The
defaults are zero RTT and no loss or bandwidth limit.

The AVSS threshold ECDSA examples mirror the threshold signature fixtures:

```bash
STOFFEL_PROGRAM=/app/programs/threshold_ecdsa_secp256k1.stflb \
STOFFEL_MPC_CURVE=secp256k1 \
docker compose -f docker-compose.avss.yml up --build

STOFFEL_PROGRAM=/app/programs/threshold_ecdsa_p256.stflb \
STOFFEL_MPC_CURVE=p-256 \
docker compose -f docker-compose.avss.yml up --build
```

The Stoffel source for these programs lives in `crates/stoffel-lang/examples/threshold_signatures/threshold_ecdsa_secp256k1/main.stfl` and `crates/stoffel-lang/examples/threshold_signatures/threshold_ecdsa_p256/main.stfl`. The VM only provides primitive helpers for field inversion, converting an opened curve point to `x mod q`, and formatting the final ECDSA output. The threshold ECDSA protocol itself is expressed in the Stoffel program. The returned layout is fixed-width big-endian `r(32) || s(32) || sec1_compressed_pk(33)`, so callers can DER-encode `(r, s)` directly.

For the AVSS certificate-signing path, run `/app/programs/avss_certificate_keygen.stflb` with `STOFFEL_MPC_CURVE=secp256k1` or `STOFFEL_MPC_CURVE=p-256` to persist each party's CA signing share. Keygen is idempotent: it loads the existing share if the storage key already exists and only generates on first use. Then run `/app/programs/avss_certificate_sign.stflb` with `STOFFEL_WAIT_FOR_CLIENTS=1`; the client submits the real SHA-256 TBS digest and reconstructs fixed-width threshold ECDSA `r || s` material with `--outputs 2`. The corresponding Stoffel source lives in `crates/stoffel-lang/examples/avss_certificate/keygen/main.stfl` and `crates/stoffel-lang/examples/avss_certificate/sign/main.stfl`.

## Standing concurrent nodes

To run a standing mesh on one machine, use `stoffel start-mesh` (see
[Run on a standing mesh](#run-on-a-standing-mesh)). The rest of this section
describes the node itself.

`stoffel run-node --standing-node` keeps one authenticated party mesh alive until
the process receives SIGINT or SIGTERM (SIGKILL stops it immediately). It has
no finite run count. Without `--standing-node` a node runs the one execution
its coordinator publishes it and exits.

The coordinator is the admission boundary. It mints every execution identity
and publishes each execution down to the roster on one subscription the node
opens over the same certificate-pinned link it fetched the roster on, so the
certificate is the whole authorization: nothing is mounted into a node to tell
it what to run, and a node never registers an execution upwards. An operator
submits executions with `stoffel coord-ctl`, authorized by one of the
certificates the coordinator was started with in `--operator-certs`. The
coordinator owns deployment concurrency and resource limits; nodes intentionally
make no independent local admission decisions, which could otherwise make
different parties select different executions. A standing node with no execution
is idle, not failed: it holds its subscription and waits.

A standing node binds two sockets, and the split is the client authorization
boundary. `--bind` is the party mesh: its certificate allowlist is the
coordinator's node roster and nothing else, installed before the socket is bound
and never added to. `--client-bind` is the client ingress, and it authorizes no
certificate at all, because the transport decides a certificate before it knows
whether the connection is a peer's or a client's — so a client key on the mesh
listener would be a key with node-level standing there. Client participation is
instead the coordinator's per-execution admission, enforced per execution against
the published client roster. Clients are given the `--client-bind` addresses, not
the mesh ones (`stoffel run-node --client --client-transport-servers`).
`--client-cert-dir` is the catalog a node resolves a published client identity
against; it is not a transport allowlist.

Authorization runs the other way too. A client pins the node roster its
coordinator serves as its own peer allowlist before its first dial, so an
address that answers with a certificate the roster does not name is refused at
the handshake instead of being trusted for having answered. That is why a
client requires `--off-chain-coord` and `--coord-cert`: the addresses in
`--servers` and `--client-transport-servers` are routing, and the coordinator
is the only source of the identities behind them.

Authorizing no certificate is not the same as accepting without limit. The
client socket is reachable by anyone, so what it will hold is bounded
explicitly: 1024 concurrent connections in total, at most a quarter of them
from any one certificate, and nothing at all from a handshake that exposed no
client certificate public key — such a connection could never match a published
admission, so it is closed rather than kept. The caps are sized well above any
real deployment's load, because a cap a healthy deployment can reach is an
outage rather than a bound. Refusals are summarised rather than logged one per
connection, because log volume is a resource too.

Programs are immutable content-addressed artifacts. An admission launches the
execution after setup emits Ready; its online task then waits for the admitted
clients. The coordinator publishes the minted 256-bit execution identity, the
program's content address, the entry point and one pre-registered client per
program slot — named by the public key the coordinator reasons about, which the
node resolves against the certificate catalog it froze at startup. A published
client the node holds no certificate for refuses the whole admission. Every
party independently recomputes a commitment over the published admission plus
its own catalogs and the parties compare it before any correlated preprocessing
moves, so a coordinator that published different admissions to different parties
fails closed. The program manifest supplies the MPC backend, curve, and client
input shape; the coordinator does not repeat those values. An execution identity
is single use: `--admitted-store` is a durable LMDB index of every identity the
node has admitted, and it must be retained exactly as long as
`--preproc-store`.

A node started with `--allow-open-admission` also runs open executions, which
name no clients (`stoffel coord-ctl submit --open-admission`). Native and
browser clients then fill the program's client slots first come, first served,
in any mix and without being in the `--client-cert-dir` catalog:

- a native client runs `stoffel run-node --client` with its own `--cert` and
  `--key`, and names the `--client-slot` it takes (only an open execution's
  clients do): one, or a range such as `1-5`,
  of which it gets the lowest free one. The program fixes what a slot sends and
  receives; the slots of a range all have to take the same inputs, but may have
  different outputs. Nobody has to know the certificate beforehand: it may be
  self-signed, unless the coordinator requires a cohort CA;
- a browser binds a slot with the coordinator's `browser_bind_open_identity`,
  using the key it generated for its session instead of a passkey.

Nodes learn who the clients are from the coordinator. Use it only where reaching
the coordinator is access-controlled, since anyone who can reach it can take every
slot. `run_on_standing_mesh_with_admission` drives such an execution with
freshly generated client identities.

#### Optional clients

A program can take inputs from optional clients besides its required ones. It
reads them through `OptionalClientStore`, a pool apart from `ClientStore`:
`OptionalClientStore.get_number_clients()` is how many optional clients took
part, and `OptionalClientStore.take_share(i, j)` (or `take_share_bool`,
`take_share_fixed`) is input `j` of the `i`-th of them, counted from 0 without
gaps. Every optional client sends the same inputs and receives no outputs.

```python
def main() -> int64:
  var sum: secret int64 = 0
  for i in 0..OptionalClientStore.get_number_clients():
    var value: secret int64 = OptionalClientStore.take_share(i, 0)
    sum = sum + value
  return Share.open(Share.retag(sum, 64))
```

The operator sets the pool's size and how long its clients have to connect when
submitting: `stoffel coord-ctl submit --optional-clients 5 --optional-window 10`
(the inputs each sends are read from `--program-file`, or given with
`--optional-inputs`). The two pools are numbered separately, each from 0: a
client of an open execution joins a required slot with `--client-slot` and an
optional slot with `--optional-slot`, e.g. `--optional-slot 0-4`, never both.
Under pre-registration, `--optional-client <slot>=<cert>` names an optional
slot's client, which then gives neither flag: its certificate names its slot. The window opens when the execution reaches input-mask reservation. An
optional client takes part if it has joined and reserved its masks before the
window closes; the execution then goes on with those, at once if all optional
slots have connected, and refuses later ones. Required clients are always
waited for. A standing node prepares the preprocessing for an execution with
optional clients when it runs, sized to its pool, rather than taking it from the
program's reservoir.

#### Party-direct inputs

With `stoffel coord-ctl submit --direct-inputs`, the clients send their
inputs straight to the parties instead of through the coordinator, under either
admission policy and with or without optional clients. A client runs as a
protocol participant of the backend's client input protocol (HoneyBadger or
AVSS) on the parties' client-facing listeners, which it is given with
`--client-transport-servers` (the parties' `--client-bind` addresses, in the
same party order as `--servers`):

```bash
./target/release/stoffel run-node --client \
  --program path/to/program.stflb \
  --inputs 20 \
  --servers node0.example:16180,node1.example:16180,node2.example:16180,node3.example:16180,node4.example:16180 \
  --client-transport-servers 10.0.0.10:9100,10.0.0.11:9100,10.0.0.12:9100,10.0.0.13:9100,10.0.0.14:9100 \
  --n-parties 5 --threshold 1 \
  --cohort-ca-root ids/cohort-ca.pem \
  --cert ids/clients/cert0.crt --key ids/clients/key0.der \
  --execution-id "$STOFFEL_EXECUTION_ID"
```

- **Pre-registered** clients never contact the coordinator: they leave out
  `--off-chain-coord`, `--client-slot` and `--optional-slot`, and the parties
  tell each client which slot its certificate holds.
- **Open** clients first bind a slot at the coordinator as usual
  (`--off-chain-coord`, and `--client-slot` or `--optional-slot`), then send
  their inputs to the parties once the coordinator has frozen the clients.

A client checks each party before trusting it with a share. The parties'
client-facing QUIC listeners can only be pinned by key, so the client first opens
TLS to each party's RPC listener (`--servers`): with `--cohort-ca-root` the
party's certificate must chain to the cohort root and name the dialed DNS name,
with `--allow-self-signed-cohort` any certificate is accepted, and with a
coordinator the key must also be in its roster. The client then accepts exactly
those keys on the QUIC listeners. The parties, in turn, admit a client by the key
the coordinator's admissions name: the key an open client bound with, whose
certificate the coordinator checked against the cohort CA when it has one, or the
key the operator pre-registered, which no CA vouches for.

The coordinator still drives the rounds: the parties skip its input rounds once
every required slot is bound and the optional clients' window, which opens with
`Preprocessing`, has closed or every optional slot is bound. The parties then
wait for the clients' hellos for a grace period, `--client-grace-period` seconds
(30 by default), required and optional clients alike, and agree on which clients
reached all of them. The grace period is independent of `--optional-window`,
which bounds only how long open optional clients may bind their slots at the
coordinator; pre-registered optional clients have only the grace period. A
required client that did not reach all parties aborts the execution; an
optional one is left out, and `OptionalClientStore` lists only those that took
part. The parties prepare the preprocessing when the execution runs, sized to the
clients present. Outputs are still fetched from the coordinator
(`--outputs-only`).

Limitation: the parties take the union of what each says it missed, so any one
party can leave a client out by claiming it never heard from it, or abort the
execution the same way for a required client. It learns no input by doing so,
and every party computes on the same clients' inputs, but a malicious party can
censor clients.

This differs from the design in STO-1144: a missing required client
aborts rather than being dropped, so clients that may be absent are declared as
optional clients (`OptionalClientStore`, one input layout) rather than as dynamic
client templates; the material is prepared per execution rather than drawn from a
reservoir sized for a node-wide direct-client capacity; open admission works too;
and no per-execution input-progress file is written.

Each execution receives an isolated
transport inbox and storage scope, with preprocessing material destructively
allocated from its program reservoir. `--pool-id` must be globally unique for a
live deployment, and the volume is what enforces that rather than trusting it: a
standing pool's `--preproc-store` volume records the pool and node identity that
claimed it on its first open, and every later opener presenting a different pool
or node is refused. Attaching a copy of one volume to a second pool — or sharing
one volume between two parties — therefore fails at startup rather than letting
both serve the same correlated material. Two deployments that share *both* a
pool id and a node identity are indistinguishable to that record, but the key
namespace is derived from the pool id, so in the protocol's own terms they are
one node in one pool; a pool-id collision is a separate defect, which is why
`--pool-id` is required and the all-zero value is refused. A one-shot
`--preproc-store` volume records no pool at all, so it admits a second one-shot
opener and refuses every standing pool. What keeps two concurrent one-shot
openers from serving the same item is not the owner record but the draw itself,
which removes material from the volume in the same write transaction that hands
it out. A volume written before a commit became a division of the generated pool
carries no marker and is refused outright: its material may already have served
an execution, so it must be deleted and regenerated rather than migrated. The
marker speaks to how a volume was created, so it is not on its own enough:
rolling an older image onto a retained volume and then rolling forward would
leave material a copying commit wrote beside a valid marker. Preprocessing
material therefore carries a key prefix that older binaries do not write, and a
volume holding a record under any prefix only an older binary wrote — the old
material prefix, or the reservation-index namespace such binaries persisted
beside the material — is refused at startup, on every open rather than only the
first. Metadata claiming that the first N items of a pool are already spent is
refused on the same grounds, since material is removed when it is drawn and so
nothing current writes such a cursor. The practical consequence for operators:
after a rollback, delete the preprocessing volume (and its `--admitted-store`)
and let the node regenerate; there is no in-place upgrade, by design. Reservoirs are warmed before readiness and refilled as execution bursts
consume them. The default nine-execution burst is admitted from ten warm
bundles before a refill owns the program's preprocessing lane.

### Durable storage and operator queries

Start the coordinator with `--storage-catalog /var/lib/stoffel/catalog/storage.redb`
and each standing party with a persistent `--local-store`. The standing Compose
stack mounts both kinds of state. The operator resolves the authenticated tenant
and reuses the instance ID it assigned when creating the program instance.
`--tenant-id` selects durable storage. Include `--storage-instance-id` for an
isolated instance or omit it to select the tenant-wide namespace explicitly.
Both IDs use 64 hexadecimal characters and must be nonzero. An open execution
cannot use durable storage.

```bash
auth=(--coordinator host:31415 --coord-cert coordinator.crt --cert operator.crt --key operator.der
      --cohort-ca-root ca-root.crt)  # or --allow-self-signed-cohort
stoffel coord-ctl submit "${auth[@]}" --program "$PROGRAM_ID" \
  --tenant-id "$TENANT_ID" --storage-instance-id "$INSTANCE_ID"
stoffel coord-ctl list-tenants "${auth[@]}" --json
stoffel coord-ctl list-storage-scopes "${auth[@]}" --tenant-id "$TENANT_ID" --json
```

Only registered operators can query the catalog. It lists admitted scope IDs,
including historical program builds, and survives coordinator restarts when
its volume is retained. Party-local values stay on the parties. The CLI also
filters by `--program-id` or `--storage-instance-id`.

The standing runtime serializes access to the same scope through cleanup. The
namespace binds the tenant, instance, compiled program, pool, roster, and
party identity. A new build or mesh identity selects fresh state. Preserve the
existing volumes and migrate explicitly when a deployment needs to carry
state across that change. A run without a tenant uses execution-scoped scratch
storage, which is cleared on cleanup and on startup.

The production-shaped five-party acceptance campaigns use the current VM,
coordinator, and networking worktrees:

```bash
STOFFEL_COORDINATOR_CONTEXT=/absolute/path/to/stoffel-mpc-coordinator \
STOFFEL_NETWORK_CONTEXT=/absolute/path/to/stoffel-networking \
docker/test-standing-concurrency.sh

STOFFEL_COORDINATOR_CONTEXT=/absolute/path/to/stoffel-mpc-coordinator \
STOFFEL_NETWORK_CONTEXT=/absolute/path/to/stoffel-networking \
docker/test-standing-adversarial.sh
```

Both of those run standing nodes. The one-shot `--preproc-store` deployment — a
party that exits when its execution finishes, over a volume that outlives it —
is a different code path, and it has its own suite: two sequential
coordinator-minted executions over retained volumes, asserting that the first
banks only what it does not keep and that the second therefore finds the banked
material short of its own targets.

```bash
STOFFEL_COORDINATOR_CONTEXT=/absolute/path/to/stoffel-mpc-coordinator \
STOFFEL_NETWORK_CONTEXT=/absolute/path/to/stoffel-networking \
docker/test-oneshot-preproc-store.sh
```

## C Foreign Function Interface

`stoffel-vm` builds as both an `rlib` and a `cdylib`, so the runtime can also be embedded from C-compatible environments.

Relevant files:

- `include/stoffel_vm.h`
- `include/README.md`

Platform-specific library names:

- Linux: `libstoffel_vm.so`
- macOS: `libstoffel_vm.dylib`
- Windows: `stoffel_vm.dll`

## Build and Test

The workspace and `docker/coordinator-wrapper` pin `stoffel-mpc-coordinator` to
one commit. The Docker builds take the coordinator as the `coordinator` build
context (`STOFFEL_COORDINATOR_CONTEXT`), which must be at version `0.3.0`. The
CI workflows, the Compose files and the test scripts default to the same commit,
so change them together.

After reviewing a checkout, run `scripts/install-git-hooks.sh` to install or
refresh the local pre-commit snapshot. Reinstall if an older setup points
`core.hooksPath` at `.githooks`. The snapshot runs static checks by default;
`STOFFEL_HOOK_RUN_BUILD_CHECKS=1` also runs Cargo checks for a trusted checkout.

Build everything:

```bash
cargo build
```

Run the test suite:

```bash
cargo test
# Generated-Cargo and local-MPC CLI tests share one heavyweight serial group.
cargo test -p stoffel-cli --test cli -- --ignored --test-threads=1
# Run the coordinator lifecycle regressions as a separate serial step.
cargo test -p stoffel-cli --test run_node_local_coordinator_e2e -- --ignored --test-threads=1 --skip optimized_aes --skip batch_mul
```

The ordinary suite remains parallel. Keep the heavyweight CLI group in its
separate serial invocation so nested Cargo builds cannot contend with
timeout-sensitive local MPC subprocesses; CI uses the same split.

Build the runtime and CLI in release mode:

```bash
cargo build --release -p stoffel-vm -p stoffel-cli
```

HoneyBadger and AVSS backend code is built by default. Distributed party runs
select the backend from the compiled `.stflb` program manifest.

## Roadmap

Stoffel is under active development. The following capabilities are planned or
in progress and are **not yet supported**:

- **Solidity / EVM integration** — `solidity-foundry` and `solidity-hardhat`
  project templates, and tooling for using Stoffel MPC outputs from on-chain
  smart contracts. Referenced in some docs, but not yet shipped.
- **Additional SDKs** — Python and TypeScript SDKs to complement the Rust SDK.
  The C FFI surface exists today, and `stoffel-wasm-client` gives browsers
  private client inputs and outputs; higher-level language bindings are still
  in progress.
- **Hosted / managed deployment** — turnkey deployment of MPC party networks
  beyond the local runner and Docker Compose stacks.

Have a use case you don't see here? Open an issue or reach out — priorities are
shaped by what people are building.

## Learn More

To learn more about what you can build with Stoffel, visit
[stoffelmpc.com](https://stoffelmpc.com).
