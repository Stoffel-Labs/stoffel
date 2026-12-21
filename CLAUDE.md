# CLAUDE.md

This file provides guidance to Claude Code when working with the StoffelVM repository.

## Repository Overview

`StoffelVM` is a register-based virtual machine optimized for Multi-Party Computation (MPC). It executes bytecode compiled from StoffelLang, supporting both basic types (integers, booleans, strings) and complex types (objects, arrays, closures, foreign objects).

**Workspace crates:**
- `stoffel-vm` - The VM runtime library
- `stoffel-vm-types` - Shared types (instructions, values, binary format)
- `stoffel-cli` - The `stoffel` binary, including `stoffel run-node` (one MPC party, client, or local run) and `stoffel coord-ctl` (the coordinator's control plane)
- `stoffel-rust-sdk` - The Rust SDK (lib crate `stoffel`); `stoffel::node` holds the node driver, the coord-ctl tool and the local coordinator runner
- `stoffellang` (crates/stoffel-lang) - The StoffelLang compiler
- `stoffel-bindgen` - Build-time Rust binding generation for Stoffel programs

**Primary consumers:** Stoffel CLI, all SDKs
**Bytecode source:** Stoffel-Lang compiler

## Development Commands

```bash
# Build the VM
cargo build
cargo build --release

# Build specific crate
cargo build -p stoffel-vm
cargo build -p stoffel-vm-types

# Run tests
cargo test
cargo test -p stoffel-vm
cargo test -p stoffel-vm-types

# Build the stoffel CLI (it also runs MPC parties as `stoffel run-node`)
cargo build --release -p stoffel-cli

# Run a compiled program
./target/release/stoffel run-node path/to/program.stfbin [entry_function]

# Format and lint
cargo fmt
cargo clippy

# Generate documentation
cargo doc --open
```

## Repository Structure

```
StoffelVM/
├── Cargo.toml                    # Workspace definition
├── README.md
├── CLAUDE.md
├── crates/
│   ├── stoffel-vm/              # VM runtime crate
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs           # Library exports
│   │       ├── core_vm.rs       # VirtualMachine implementation
│   │       ├── functions.rs     # VMFunction definition
│   │       ├── activation.rs    # Call stack / activation records
│   │       ├── standard_library.rs # General built-in functions
│   │       ├── mpc_builtins.rs  # Share/Mpc/Rbc/Crypto/... builtins
│   │       ├── hooks.rs         # Debug/instrumentation hooks
│   │       ├── ffi.rs           # Rust FFI bridge
│   │       └── net/             # MPC network integration
│   │           └── hb_engine.rs # HoneyBadger MPC engine
│   └── stoffel-vm-types/        # Shared types crate
│       ├── Cargo.toml
│       └── src/
│           ├── lib.rs           # Type exports
│           ├── instructions.rs  # Instruction enum
│           ├── core_types.rs    # Value enum
│           ├── compiled_binary/ # Binary format handling
│           └── utils/           # Serialization utilities
├── examples/                     # Example programs
└── benches/                      # Benchmark crates
```

## Architecture

### VM Execution Model

```
Bytecode Binary (.stfbin)
    ↓
Binary Loader (stoffel-vm-types)
    ↓ VMFunction[]
VirtualMachine (stoffel-vm)
    ↓
Instruction Execution Loop
    ↓
Result (Value)
```

### Core Components

| Component | File | Purpose |
|-----------|------|---------|
| VirtualMachine | `core_vm.rs` | Main VM state and execution loop |
| VMFunction | `functions.rs` | Function representation with instructions |
| Instruction | `instructions.rs` | VM instruction enum |
| Value | `core_types.rs` | Runtime value types |
| Activation | `activation.rs` | Call stack management |
| StdLib | `standard_library.rs`, `mpc_builtins.rs` | Built-in functions |
| Hooks | `hooks.rs` | Debugging/instrumentation |
| HoneyBadgerMpcEngine | `net/hb_engine.rs` | MPC protocol integration |

### Instruction Set

**Memory Operations:**
- `LD(dest, offset)` - Load from stack
- `LDI(dest, value)` - Load immediate
- `MOV(dest, src)` - Move between registers
- `PUSHARG(reg)` - Push function argument

**Arithmetic:**
- `ADD`, `SUB`, `MUL`, `DIV`, `MOD`

**Bitwise:**
- `AND`, `OR`, `XOR`, `NOT`, `SHL`, `SHR`

**Control Flow:**
- `JMP(label)` - Unconditional jump
- `JMPEQ`, `JMPNEQ`, `JMPLT`, `JMPGT` - Conditional jumps
- `CMP(reg1, reg2)` - Compare registers
- `CALL(function)` - Function call
- `RET(reg)` - Return from function

### Value Types

```rust
pub enum Value {
    I64(i64), I32(i32), I16(i16), I8(i8),
    U64(u64), U32(u32), U16(u16), U8(u8),
    Float(F64),
    Bool(bool),
    String(String),
    Object(usize),
    Array(usize),
    Foreign(usize),
    Closure(Arc<Closure>),
    Unit,
    Share(ShareType, Vec<u8>),  // MPC secret shares
}
```

### Built-in Functions

Language-level builtins are declared, with docstrings, in
`crates/stoffel-lang/stdlib/std/*.stfl` (`std.core`, `std.mpc`, `std.crypto`,
`std.protocols`, `std.avss`). That is the reference; browse it with
`stoffel doc --std --open`, or check coverage with
`stoffel doc --std --check --deny-missing`.

VM-internal builtins have no `.stfl` declaration and are emitted by the
compiler for object, field and list operations:

| Function | Purpose |
|----------|---------|
| `create_object` | Create key-value object |
| `get_field` / `set_field` | Read / write an object field or array element |
| `get_or_create_array_field` | Read an array field, creating it on first use |
| `array_length` / `array_push` | Array length / append |
| `array_concat` / `array_repeat` / `array_equals` | List `+`, `*` and `==` |

## Key Files

### `crates/stoffel-vm/src/core_vm.rs`
Main VirtualMachine implementation:
- Register management
- Instruction execution loop
- Function dispatch
- Value operations

### `crates/stoffel-vm/src/net/hb_engine.rs`
HoneyBadger MPC engine integration:
- C FFI exports for SDK bindings
- MPC operation dispatch
- Network message handling

### `crates/stoffel-vm-types/src/instructions.rs`
Instruction enum defining all VM operations:
- Must stay in sync with Stoffel-Lang codegen
- Serialization for binary format

### `crates/stoffel-vm-types/src/core_types.rs`
Value enum and type definitions:
- Runtime value representation
- Type conversion utilities

### `crates/stoffel-vm-types/src/compiled_binary/`
Binary format handling:
- `utils.rs` - Load/save compiled binaries
- Binary format versioning

## API Contracts

### With Stoffel-Lang

The compiler emits instructions from `stoffel-vm-types`:
```rust
use stoffel_vm_types::Instruction;
use stoffel_vm_types::Value;
```

Any instruction changes require compiler updates.

### With SDKs

SDKs use the VM via:
1. **Rust crate** - Direct `VirtualMachine` API
2. **C FFI** - Exports in `ffi.rs` and `net/hb_engine.rs`

```rust
// Rust SDK usage
use stoffel_vm::VirtualMachine;

let vm = VirtualMachine::new();
vm.register_function(func);
let result = vm.execute("main")?;
```

### With mpc-protocols

MPC operations use `HoneyBadgerMpcEngine`:
- Preprocessing coordination
- Secure multiplication
- Input/output protocols

## Common Tasks

### Adding a New Instruction

1. Add variant to `Instruction` enum in `stoffel-vm-types/src/instructions.rs`
2. Implement execution in `stoffel-vm/src/core_vm.rs`
3. Update Stoffel-Lang codegen to emit the instruction
4. Update binary format version if serialization changes
5. Add tests

### Adding a Built-in Function

1. Declare it with a docstring in `crates/stoffel-lang/stdlib/std/*.stfl`
   (`{.builtin.}` or `{.builtin: "vm_symbol".}`; Google-style `Args:`,
   `Returns:`, `Raises:`, `Examples:` and, for MPC operations, `MPC:`)
2. Implement and register it in the VM: general builtins in
   `crates/stoffel-vm/src/standard_library.rs` (`FUNCTION_NAMES` + `register`),
   MPC builtins in `crates/stoffel-vm/src/mpc_builtins.rs`
   (`MPC_BUILTIN_FUNCTIONS` + the `mpc_builtins/` submodule)
3. `stoffel doc --std --check --deny-missing` must pass (the stoffellang test
   `stdlib_is_fully_documented_with_no_lint_findings` enforces it in CI)
4. Add tests

### Modifying Value Types

1. Update `Value` enum in `stoffel-vm-types/src/core_types.rs`
2. Update type handling in `core_vm.rs`
3. Update serialization in `compiled_binary/`
4. Sync with Stoffel-Lang type system

### Extending FFI

1. Add C-compatible function with `#[no_mangle]` and `extern "C"`
2. Place in `ffi.rs` or `net/hb_engine.rs` as appropriate
3. Update SDK bindings (Python ctypes, TypeScript WASM)
4. Test cross-language calls

## Testing

```bash
# Run all VM tests
cargo test

# Run specific crate tests
cargo test -p stoffel-vm
cargo test -p stoffel-vm-types

# Test with a compiled program
./target/release/stoffel run-node examples/hello_world.stfbin
```

## Dependencies

| Crate | Purpose |
|-------|---------|
| `tokio` | Async runtime for MPC |
| `serde` + `bincode` | Serialization |
| `ark-ff` | Field arithmetic for MPC |
| `tracing` | Logging/observability |

## Sync with Other Repos

### When Instruction Set Changes
- [ ] Update `Stoffel-Lang` codegen
- [ ] Update `Stoffel-Dev/CLAUDE.md` instruction table
- [ ] Update `docs/src/stoffel-vm/instructions.md`
- [ ] Bump binary format version if needed

### When Value Types Change
- [ ] Update `Stoffel-Lang` type system
- [ ] Update SDK value handling
- [ ] Update serialization format

### When FFI Exports Change
- [ ] Update `stoffel-python-sdk` ctypes bindings
- [ ] Update `stoffel-typescript-sdk` WASM bridge
- [ ] Regenerate header files if applicable

### When Built-ins Change
- [ ] Write or update the docstring in `crates/stoffel-lang/stdlib/std/*.stfl`;
      `stoffel doc --std --check --deny-missing` must pass
- [ ] Update the VM-internal builtins list in README.md if a builtin has no
      `.stfl` declaration
