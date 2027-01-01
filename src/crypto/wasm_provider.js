"use strict";

const TYPED_ARRAY_PROTOTYPE = Object.getPrototypeOf(Uint8Array.prototype);
const TYPED_ARRAY_GETTERS = Object.freeze({
  tag: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, Symbol.toStringTag).get,
  buffer: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "buffer").get,
  byteOffset: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteOffset").get,
  byteLength: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteLength").get,
});
const WASM_PROVIDER_STACK_BYTES = 1024 * 1024;
const MAX_PROVIDER_BYTES = 256 * 1024 * 1024;
const MAX_AAD_BYTES = 1024 * 1024;
const MAX_INFO_BYTES = 4096;
const MAX_PASSWORD_BYTES = 1024;
const MAX_ARENA_OPERATION_BYTES = 508 * 1024 * 1024;
const ARGON2_MAX_MEMORY_KIB = 64 * 1024;
const ARGON2_MAX_WORK_KIB_PASSES = 256 * 1024;
const ARGON2_MAX_PASSES = 10;
const ARGON2_MAX_LANES = 16;

function requireUint32Parameter(value, name) {
  if (typeof value !== "number" || !Number.isInteger(value) ||
      value < 0 || value > 0xffffffff) {
    throw new TypeError(name + " must be an unsigned 32-bit integer.");
  }
  return value;
}

function validateArgon2Params(memoryKiB, passes, lanes) {
  memoryKiB = requireUint32Parameter(memoryKiB, "memoryKiB");
  passes = requireUint32Parameter(passes, "passes");
  lanes = requireUint32Parameter(lanes, "lanes");
  if (lanes < 1 || lanes > ARGON2_MAX_LANES ||
      passes < 1 || passes > ARGON2_MAX_PASSES ||
      memoryKiB < 8 * lanes || memoryKiB > ARGON2_MAX_MEMORY_KIB ||
      memoryKiB * passes > ARGON2_MAX_WORK_KIB_PASSES) {
    throw new RangeError("Argon2id parameters are outside the accepted provider limits.");
  }
  return { memoryKiB, passes, lanes };
}

function estimateOperationArenaBytes(inputLengths, outputLengths, workspaceBytes = 0) {
  if (!Array.isArray(inputLengths) || !Array.isArray(outputLengths) ||
      !Number.isSafeInteger(workspaceBytes) || workspaceBytes < 0) {
    throw new TypeError("WASM operation allocation dimensions are invalid.");
  }
  let total = workspaceBytes;
  for (const length of [...inputLengths, ...outputLengths]) {
    if (!Number.isSafeInteger(length) || length < 0) {
      throw new RangeError("WASM operation allocation length is invalid.");
    }
    // w_alloc aligns each allocation to 16 bytes and normalizes zero-byte
    // allocations to one byte. Round each request up independently.
    total += Math.ceil(Math.max(1, length) / 16) * 16;
  }
  if (!Number.isSafeInteger(total) || total > MAX_ARENA_OPERATION_BYTES) {
    throw new RangeError("WASM cryptographic operation exceeds the total memory budget.");
  }
  return total;
}

const REQUIRED_EXPORTS = Object.freeze([
  "memory", "__stack_pointer", "__heap_base", "w_alloc", "w_reset", "w_aead_encrypt", "w_aead_decrypt",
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
    if (name === "memory" ? !(api[name] instanceof WebAssembly.Memory) :
        name === "__stack_pointer" || name === "__heap_base" ? !(api[name] instanceof WebAssembly.Global) :
        typeof api[name] !== "function") {
      throw new Error("The WASM cryptographic provider is missing a required export: " + name);
    }
  }

  if (api.__stack_pointer.value !== WASM_PROVIDER_STACK_BYTES ||
      api.__heap_base.value <= WASM_PROVIDER_STACK_BYTES ||
      api.memory.buffer.byteLength < api.__heap_base.value) {
    throw new Error("The WASM cryptographic provider has an incompatible stack/heap layout.");
  }

  // The crypto helper is linked with --stack-first and a fixed 1 MiB stack
  // occupying [0, WASM_PROVIDER_STACK_BYTES). Its only caller is synchronous
  // host JavaScript and it has no imports, so after an exported call returns
  // (or traps) no C frame remains live. Clear that isolated region and restore
  // the mutable stack pointer even when a trap skipped a C epilogue.
  function wipeProviderStack() {
    if (api.memory.buffer.byteLength < WASM_PROVIDER_STACK_BYTES) {
      throw new Error("The WASM cryptographic provider stack is outside linear memory.");
    }
    new Uint8Array(api.memory.buffer, 0, WASM_PROVIDER_STACK_BYTES).fill(0);
    api.__stack_pointer.value = WASM_PROVIDER_STACK_BYTES;
    if (api.__stack_pointer.value !== WASM_PROVIDER_STACK_BYTES) {
      throw new Error("The WASM cryptographic provider stack pointer could not be restored.");
    }
  }

  function isProviderStackZeroed() {
    const stack = new Uint8Array(api.memory.buffer, 0, WASM_PROVIDER_STACK_BYTES);
    for (let index = 0; index < stack.length; index++) {
      if (stack[index] !== 0) return false;
    }
    return true;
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
    if (exactLength !== undefined && byteLength !== exactLength) {
      throw new TypeError(name + " must be exactly " + exactLength + " bytes.");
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

  function validateInputLimit(value, name, maximumLength) {
    let tag;
    let byteLength;
    try {
      tag = TYPED_ARRAY_GETTERS.tag.call(value);
      byteLength = TYPED_ARRAY_GETTERS.byteLength.call(value);
    } catch {
      throw new TypeError(name + " must be a genuine Uint8Array or Buffer view.");
    }
    if (tag !== "Uint8Array") throw new TypeError(name + " must be a Uint8Array or Buffer.");
    if (!Number.isSafeInteger(byteLength) || byteLength > maximumLength) {
      throw new RangeError(name + " exceeds the provider input limit.");
    }
    return byteLength;
  }

  function run(inputs, outputLengths, call, workspaceBytes = 0) {
    const copied = [];
    let pendingOutputs = null;
    try {
      for (const item of inputs) copied.push(requireBuffer(item.value, item.name, item.length));
      const outputs = typeof outputLengths === "function" ? outputLengths(copied) : outputLengths;
      if (!Array.isArray(outputs)) throw new TypeError("WASM output lengths must be an array.");
      for (const outputLength of outputs) {
        if (!Number.isSafeInteger(outputLength) || outputLength < 1 || outputLength > MAX_PROVIDER_BYTES) {
          throw new RangeError("WASM cryptographic output length is outside policy.");
        }
      }
      // Keep 4 MiB below the 512 MiB linear-memory ceiling for static data,
      // runtime stack, alignment slack, and allocator metadata. Argon2's work
      // area is included even though the C export allocates it internally.
      const operationBytes = estimateOperationArenaBytes(
        copied.map((input) => input.length), outputs, workspaceBytes
      );
      const pointers = [];
      for (const input of copied) {
        const pointer = api.w_alloc(input.length);
        if (!pointer) throw new Error("WASM cryptographic provider memory limit exceeded.");
        pointers.push(pointer);
      }
      const outputPointers = [];
      for (const outputLength of outputs) {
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
      const copiedOutputs = [];
      try {
        for (let index = 0; index < outputPointers.length; index++) {
          const pointer = outputPointers[index];
          copiedOutputs.push(Buffer.from(memoryView.subarray(pointer, pointer + outputs[index])));
        }
        pendingOutputs = copiedOutputs;
        return copiedOutputs;
      } catch (error) {
        // A later output copy can fail after earlier outputs already contain
        // plaintext or derived key material. Do not leave those copies live.
        for (const output of copiedOutputs) output.fill(0);
        throw error;
      }
    } finally {
      try {
        api.w_reset();
      } catch (error) {
        // A reset trap aborts the pending return. Clear outputs already copied
        // out of linear memory because the caller will never receive them.
        if (pendingOutputs) {
          for (const output of pendingOutputs) output.fill(0);
        }
        throw error;
      } finally {
        try {
          wipeProviderStack();
        } catch (error) {
          if (pendingOutputs) {
            for (const output of pendingOutputs) output.fill(0);
          }
          throw error;
        } finally {
          for (const input of copied) input.fill(0);
        }
      }
    }
  }

  return Object.freeze({
    aeadEncrypt(key, nonce, aad, plaintext) {
      validateInputLimit(aad, "AAD", MAX_AAD_BYTES);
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
      validateInputLimit(aad, "AAD", MAX_AAD_BYTES);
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
      validateInputLimit(password, "password", MAX_PASSWORD_BYTES);
      const params = validateArgon2Params(memoryKiB, passes, lanes);
      const workspaceBytes = params.memoryKiB * 1024;
      const [output] = run([
        { value: password, name: "password" },
        { value: salt, name: "salt", length: 16 },
      ], [32], (p, o, input) => api.w_argon2id(
        p[0], input[0].length, p[1], 16,
        params.memoryKiB, params.passes, params.lanes, o[0]
      ), workspaceBytes);
      return output;
    },
    hpkeSeal(ephemeralPrivateKey, recipientPublicKey, info, aad, plaintext) {
      validateInputLimit(info, "HPKE info", MAX_INFO_BYTES);
      validateInputLimit(aad, "AAD", MAX_AAD_BYTES);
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
      validateInputLimit(info, "HPKE info", MAX_INFO_BYTES);
      validateInputLimit(aad, "AAD", MAX_AAD_BYTES);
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
        stackBytes: WASM_PROVIDER_STACK_BYTES,
        stackPointer: api.__stack_pointer.value,
        heapBase: api.__heap_base.value,
        stackZeroed: isProviderStackZeroed(),
        maximumMemoryBytes: 512 * 1024 * 1024,
        maximumOperationArenaBytes: MAX_ARENA_OPERATION_BYTES,
      });
    },
  });
}

module.exports = {
  createWasmProvider,
  REQUIRED_EXPORTS,
  MAX_ARENA_OPERATION_BYTES,
  WASM_PROVIDER_STACK_BYTES,
  estimateOperationArenaBytes,
};
