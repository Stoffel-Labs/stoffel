# Stoffel WASM client

The WASM client keeps clear client values inside the browser while exchanging
mask shares and encrypted output shares through the coordinator's browser RPC.

## Persistent and concurrent executions

Create one long-lived `StoffelWasmClient` for the browser identity, then open a
handle for every execution admitted by a standing Stoffel node:

```js
const client = new StoffelWasmClient(pkcs8Key, 5, 1);
const deal = client.open_execution(dealExecutionId);
const action = client.open_execution(actionExecutionId);

// Each signed request carries its own random nonce and `created` timestamp,
// so handles share no state; opening the same ID twice is harmless.
// It also names the server it is for (the `host[:port]` this page was configured to
// dial, never one a server reported) and the session token that server's bind returned.
const audience = new URL(coordinatorUrl).host;
const dealRequest = deal.sign_request("browser_execution_status", jsonBody({}), audience, dealToken);
const actionRequest = action.sign_request("browser_execution_status", jsonBody({}), audience, actionToken);
```

Pass the returned signed request to the browser RPC together with the handle's
execution ID. After a page reload, just call `client.open_execution(id)` again;
there is no nonce counter to save or restore.

## Typed inputs and outputs

`execution.mask_inputs` accepts the same scalar value families as the native
Rust client. Signed and unsigned 64-bit values cross the JS boundary as
`BigInt`s:

```js
const inputs = [
  {
    share_type: { kind: "boolean" },
    value: { kind: "boolean", value: true },
  },
  {
    share_type: { kind: "signed_integer", bit_length: 64 },
    value: { kind: "signed_integer", value: -42n },
  },
  {
    share_type: { kind: "unsigned_integer", bit_length: 32 },
    value: { kind: "unsigned_integer", value: 4_000_000_000n },
  },
  {
    share_type: {
      kind: "fixed_point",
      total_bits: 64,
      fractional_bits: 16,
    },
    value: { kind: "fixed_point", value: 12.75 },
  },
];

const masked = execution.mask_inputs(firstReservedIndex, inputs, nodeShares);
```

Submit the result with a signature over `execution.masked_inputs_message`, which every node
checks:

```js
const status = await signedCall("browser_execution_status", {});
const message = execution.masked_inputs_message(
  Uint8Array.from(status.registration_nonce), status.client_index, firstReservedIndex, masked);
await signedCall("browser_submit_masked_inputs", {
  first_index: Number(firstReservedIndex),
  masked_inputs: masked.map((input) => input.masked_input),
  signature: Array.from(execution.sign(message)), // or the WebCrypto session key's signature
});
```

For full-width protocol inputs, use `{ kind: "field", value: bytes }`, where
`bytes` is one canonical 32-byte, big-endian BLS12-381 scalar. Field inputs are
valid for signed integers wider than one bit and for unsigned integers.

Each node signs the output shares it sends. `verify_outputs` checks `browser_output_shares`' result
against the nodes' public keys, which the page must know from its own configuration, and puts the
shares in node order:

```js
const encryptedShares = execution.verify_outputs(
  Uint8Array.from(status.registration_nonce), status.client_index, nodePublicKeys, sealedShares);
```

Typed output schemas use the same `share_type` objects without the wrapper:

```js
const values = execution.decrypt_outputs(
  [
    { kind: "boolean" },
    { kind: "unsigned_integer", bit_length: 32 },
    { kind: "fixed_point", total_bits: 64, fractional_bits: 16 },
  ],
  encryptedShares,
);
```

The result is an array of tagged values. Integer results contain JavaScript
`BigInt`s; booleans and fixed-point results contain normal JS primitives.

All request signing, input masking, and output decryption is execution-bound.
The client object only owns identity, topology, and execution lifecycle state.
