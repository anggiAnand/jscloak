"use strict";

const TYPED_ARRAY_PROTOTYPE = Object.getPrototypeOf(Uint8Array.prototype);
const TYPED_ARRAY_GETTERS = Object.freeze({
  tag: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, Symbol.toStringTag).get,
  buffer: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "buffer").get,
  byteOffset: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteOffset").get,
  byteLength: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteLength").get,
});
const MAX_PROVIDER_BYTES = 256 * 1024 * 1024;

const REQUIRED_EXPORTS = Object.freeze([
  "memory", "w_alloc", "w_reset", "w_aead_encrypt", "w_aead_decrypt",
  "w_argon2id", "w_hpke_seal", "w_hpke_open", "w_x25519_public",
]);

function createWasmProvider(wasmBytes) {
  if (!(Buffer.isBuffer(wasmBytes) || wasmBytes instanceof Uint8Array) || wasmBytes.length < 8) {
    throw new TypeError("The WASM cryptographic provider must be a non-empty byte buffer.");
  }
  const module = new WebAssembly.Module(wasmBytes);
  const imports = WebAssembly.Module.imports(module);
  if (imports.length !== 0) {
    throw new Error("The WASM cryptographic provider must not require external imports.");
  }
  const instance = new WebAssembly.Instance(module, {});
  const api = instance.exports;
  for (const name of REQUIRED_EXPORTS) {
    if (name === "memory" ? !(api[name] instanceof WebAssembly.Memory) : typeof api[name] !== "function") {
      throw new Error("The WASM cryptographic provider is missing a required export: " + name);
    }
  }

  function requireBuffer(value, name, exactLength) {
    let tag;
    let backing;
    let byteOffset;
    let byteLength;
    try {
      tag = TYPED_ARRAY_GETTERS.tag.call(value);
      backing = TYPED_ARRAY_GETTERS.buffer.call(value);
      byteOffset = TYPED_ARRAY_GETTERS.byteOffset.call(value);
      byteLength = TYPED_ARRAY_GETTERS.byteLength.call(value);
    } catch {
      throw new TypeError(name + " must be a genuine Uint8Array or Buffer view.");
    }
    if (tag !== "Uint8Array") {
      throw new TypeError(name + " must be a Uint8Array or Buffer.");
    }
    if (!Number.isSafeInteger(byteLength) || byteLength > MAX_PROVIDER_BYTES) {
      throw new RangeError(name + " exceeds the provider input limit.");
    }
    let copy;
    try {
      // Create a normal view using the intrinsic dimensions; never consult
      // caller-overridable .length/.byteLength properties during the copy.
      copy = Buffer.from(backing, byteOffset, byteLength);
      copy = Buffer.from(copy);
    } catch {
      throw new TypeError(name + " is detached or is not a valid byte view.");
    }
    if (exactLength !== undefined && copy.length !== exactLength) {
      copy.fill(0);
      throw new TypeError(name + " must be exactly " + exactLength + " bytes.");
    }
    return copy;
  }

  function run(inputs, outputLengths, call) {
    const copied = [];
    try {
      for (const item of inputs) copied.push(requireBuffer(item.value, item.name, item.length));
      const outputs = typeof outputLengths === "function" ? outputLengths(copied) : outputLengths;
      if (!Array.isArray(outputs)) throw new TypeError("WASM output lengths must be an array.");
      const pointers = [];
      for (const input of copied) {
        const pointer = api.w_alloc(input.length);
        if (!pointer) throw new Error("WASM cryptographic provider memory limit exceeded.");
        pointers.push(pointer);
      }
      const outputPointers = [];
      for (const outputLength of outputs) {
        if (!Number.isSafeInteger(outputLength) || outputLength < 1 || outputLength > 256 * 1024 * 1024) {
          throw new RangeError("WASM cryptographic output length is outside policy.");
        }
        const pointer = api.w_alloc(outputLength);
        if (!pointer) throw new Error("WASM cryptographic provider memory limit exceeded.");
        outputPointers.push(pointer);
      }

      // A later allocation can grow WebAssembly.Memory and detach earlier views.
      // Resolve the current memory buffer only after all host-side allocations.
      let memoryView = new Uint8Array(api.memory.buffer);
      for (let i = 0; i < copied.length; i++) memoryView.set(copied[i], pointers[i]);
      const status = call(pointers, outputPointers, copied);
      if (status !== 0) throw new Error(status === -2 ? "Authentication failed." : "WASM cryptographic operation failed.");

      // Argon2id may grow memory while allocating its work area.
      memoryView = new Uint8Array(api.memory.buffer);
      return outputPointers.map((pointer, index) =>
        Buffer.from(memoryView.subarray(pointer, pointer + outputs[index]))
      );
    } finally {
      try {
        api.w_reset();
      } finally {
        for (const input of copied) input.fill(0);
      }
    }
  }

  return Object.freeze({
    aeadEncrypt(key, nonce, aad, plaintext) {
      const [output] = run([
        { value: key, name: "key", length: 32 },
        { value: nonce, name: "nonce", length: 12 },
        { value: aad, name: "AAD" },
        { value: plaintext, name: "plaintext" },
      ], (input) => [input[3].length + 16], (p, o, input) =>
        api.w_aead_encrypt(p[0], p[1], p[2], input[2].length, p[3], input[3].length, o[0]));
      return output;
    },
    aeadDecrypt(key, nonce, aad, ciphertextAndTag) {
      const [output] = run([
        { value: key, name: "key", length: 32 },
        { value: nonce, name: "nonce", length: 12 },
        { value: aad, name: "AAD" },
        { value: ciphertextAndTag, name: "ciphertext" },
      ], (input) => {
        if (input[3].length <= 16) throw new TypeError("AEAD ciphertext is too short.");
        return [input[3].length - 16];
      }, (p, o, input) =>
        api.w_aead_decrypt(p[0], p[1], p[2], input[2].length, p[3], input[3].length, o[0]));
      return output;
    },
    argon2id(password, salt, memoryKiB, passes, lanes) {
      const [output] = run([
        { value: password, name: "password" },
        { value: salt, name: "salt", length: 16 },
      ], [32], (p, o, input) => api.w_argon2id(
        p[0], input[0].length, p[1], 16, memoryKiB, passes, lanes, o[0]
      ));
      return output;
    },
    hpkeSeal(ephemeralPrivateKey, recipientPublicKey, info, aad, plaintext) {
      const [enc, ciphertext] = run([
        { value: ephemeralPrivateKey, name: "ephemeral private key", length: 32 },
        { value: recipientPublicKey, name: "recipient public key", length: 32 },
        { value: info, name: "HPKE info" },
        { value: aad, name: "AAD" },
        { value: plaintext, name: "plaintext" },
      ], (input) => [32, input[4].length + 16], (p, o, input) => api.w_hpke_seal(
        p[0], p[1], p[2], input[2].length, p[3], input[3].length,
        p[4], input[4].length, o[0], o[1]
      ));
      return { enc, ciphertext };
    },
    hpkeOpen(enc, recipientPrivateKey, info, aad, ciphertextAndTag) {
      const [plaintext] = run([
        { value: enc, name: "encapsulated key", length: 32 },
        { value: recipientPrivateKey, name: "recipient private key", length: 32 },
        { value: info, name: "HPKE info" },
        { value: aad, name: "AAD" },
        { value: ciphertextAndTag, name: "ciphertext" },
      ], (input) => {
        if (input[4].length <= 16) throw new TypeError("HPKE ciphertext is too short.");
        return [input[4].length - 16];
      }, (p, o, input) => api.w_hpke_open(
        p[0], p[1], p[2], input[2].length, p[3], input[3].length,
        p[4], input[4].length, o[0]
      ));
      return plaintext;
    },
    x25519Public(privateKey) {
      const [publicKey] = run([
        { value: privateKey, name: "private key", length: 32 },
      ], [32], (p, o) => api.w_x25519_public(p[0], o[0]));
      return publicKey;
    },
    wipe(value) {
      if (Buffer.isBuffer(value) || value instanceof Uint8Array) value.fill(0);
    },
    inspect() {
      return Object.freeze({
        imports: WebAssembly.Module.imports(module),
        exports: WebAssembly.Module.exports(module).map((entry) => entry.name),
        memoryBytes: api.memory.buffer.byteLength,
        maximumMemoryBytes: 512 * 1024 * 1024,
      });
    },
  });
}

module.exports = { createWasmProvider, REQUIRED_EXPORTS };
