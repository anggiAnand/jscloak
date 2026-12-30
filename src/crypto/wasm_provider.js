"use strict";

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
    if (!(Buffer.isBuffer(value) || value instanceof Uint8Array)) {
      throw new TypeError(name + " must be a byte buffer.");
    }
    const copy = Buffer.from(value);
    if (exactLength !== undefined && copy.length !== exactLength) {
      copy.fill(0);
      throw new TypeError(name + " must be exactly " + exactLength + " bytes.");
    }
    if (copy.length > 256 * 1024 * 1024) {
      copy.fill(0);
      throw new RangeError(name + " exceeds the provider input limit.");
    }
    return copy;
  }

  function run(inputs, outputs, call) {
    const copied = [];
    try {
      for (const item of inputs) copied.push(requireBuffer(item.value, item.name, item.length));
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
      const status = call(pointers, outputPointers);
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
      ], [Buffer.byteLength(plaintext) + 16], (p, o) =>
        api.w_aead_encrypt(p[0], p[1], p[2], Buffer.byteLength(aad), p[3], Buffer.byteLength(plaintext), o[0]));
      return output;
    },
    aeadDecrypt(key, nonce, aad, ciphertextAndTag) {
      const combinedLength = Buffer.byteLength(ciphertextAndTag);
      if (combinedLength <= 16) throw new TypeError("AEAD ciphertext is too short.");
      const [output] = run([
        { value: key, name: "key", length: 32 },
        { value: nonce, name: "nonce", length: 12 },
        { value: aad, name: "AAD" },
        { value: ciphertextAndTag, name: "ciphertext" },
      ], [combinedLength - 16], (p, o) =>
        api.w_aead_decrypt(p[0], p[1], p[2], Buffer.byteLength(aad), p[3], combinedLength, o[0]));
      return output;
    },
    argon2id(password, salt, memoryKiB, passes, lanes) {
      const [output] = run([
        { value: password, name: "password" },
        { value: salt, name: "salt", length: 16 },
      ], [32], (p, o) => api.w_argon2id(
        p[0], Buffer.byteLength(password), p[1], 16, memoryKiB, passes, lanes, o[0]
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
      ], [32, Buffer.byteLength(plaintext) + 16], (p, o) => api.w_hpke_seal(
        p[0], p[1], p[2], Buffer.byteLength(info), p[3], Buffer.byteLength(aad),
        p[4], Buffer.byteLength(plaintext), o[0], o[1]
      ));
      return { enc, ciphertext };
    },
    hpkeOpen(enc, recipientPrivateKey, info, aad, ciphertextAndTag) {
      const combinedLength = Buffer.byteLength(ciphertextAndTag);
      if (combinedLength <= 16) throw new TypeError("HPKE ciphertext is too short.");
      const [plaintext] = run([
        { value: enc, name: "encapsulated key", length: 32 },
        { value: recipientPrivateKey, name: "recipient private key", length: 32 },
        { value: info, name: "HPKE info" },
        { value: aad, name: "AAD" },
        { value: ciphertextAndTag, name: "ciphertext" },
      ], [combinedLength - 16], (p, o) => api.w_hpke_open(
        p[0], p[1], p[2], Buffer.byteLength(info), p[3], Buffer.byteLength(aad),
        p[4], combinedLength, o[0]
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
