"use strict";

const UNLOCK_FAILED_MESSAGE =
  "Unable to unlock: the credential is invalid or the protected payload is damaged.";

function credentialInputError(message) {
  const error = new Error(message);
  error.code = "ERR_JSCLOAK_CREDENTIAL_INPUT";
  return error;
}

function decodeBase64Url(value, expectedLength, label) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let encoded;
  let owned = false;
  if (Buffer.isBuffer(value)) {
    encoded = value;
  } else if (typeof value === "string") {
    if (value.length !== Math.ceil(expectedLength * 8 / 6) ||
        Array.from(value).some((character) => character.charCodeAt(0) > 0x7f)) {
      throw credentialInputError(label + " must be unpadded base64url of the expected length.");
    }
    encoded = Buffer.from(value, "ascii");
    owned = true;
  } else {
    throw credentialInputError(label + " must be unpadded base64url of the expected length.");
  }

  let decoded = null;
  try {
    if (encoded.length !== Math.ceil(expectedLength * 8 / 6)) {
      throw credentialInputError(label + " must be unpadded base64url of the expected length.");
    }
    decoded = Buffer.alloc(expectedLength);
    let accumulator = 0;
    let bits = 0;
    let outputOffset = 0;
    for (const byte of encoded) {
      const character = String.fromCharCode(byte);
      const value6 = alphabet.indexOf(character);
      if (value6 < 0) {
        throw credentialInputError(label + " must be unpadded base64url of the expected length.");
      }
      accumulator = (accumulator << 6) | value6;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        if (outputOffset >= expectedLength) {
          throw credentialInputError(label + " has an invalid encoded length.");
        }
        decoded[outputOffset++] = (accumulator >>> bits) & 0xff;
        accumulator &= (1 << bits) - 1;
      }
    }
    if (outputOffset !== expectedLength || bits !== 2 || accumulator !== 0) {
      throw credentialInputError(label + " has an invalid byte length or encoding.");
    }
    const result = decoded;
    decoded = null;
    return result;
  } finally {
    if (decoded) decoded.fill(0);
    if (owned) encoded.fill(0);
  }
}

function parseCredential(keyMode, value, keyEnv, envelope) {
  if (keyMode === envelope.KEY_MODE_SYMMETRIC) {
    return { mode: "key", key: decodeBase64Url(value, 32, keyEnv) };
  }
  if (keyMode === envelope.KEY_MODE_PASSWORD) {
    const passwordLength = Buffer.isBuffer(value) ? value.length : Buffer.byteLength(value, "utf8");
    if (passwordLength < 1 || passwordLength > 1024) {
      throw credentialInputError("Password must encode to 1–1024 UTF-8 bytes.");
    }
    return {
      mode: "password",
      password: Buffer.isBuffer(value) ? Buffer.from(value) : Buffer.from(value, "utf8"),
    };
  }
  if (keyMode === envelope.KEY_MODE_RECIPIENTS) {
    const jsonValue = Buffer.isBuffer(value) ? value.toString("utf8") : value;
    if (Buffer.byteLength(jsonValue, "utf8") > 4096) {
      throw credentialInputError("Recipient private-key JSON exceeds the 4096-byte limit.");
    }
    let encodedKeys;
    try {
      encodedKeys = JSON.parse(jsonValue);
    } catch {
      throw credentialInputError(keyEnv + " must be a JSON array.");
    }
    if (!Array.isArray(encodedKeys) || encodedKeys.length < 1 || encodedKeys.length > 16) {
      throw credentialInputError(keyEnv + " must contain between 1 and 16 private keys.");
    }
    const privateKeys = [];
    try {
      for (const encoded of encodedKeys) {
        privateKeys.push(decodeBase64Url(encoded, 32, "recipient private key"));
      }
      return { mode: "recipients", privateKeys };
    } catch (error) {
      for (const key of privateKeys) key.fill(0);
      throw error;
    } finally {
      encodedKeys.fill(null);
    }
  }
  throw new Error("Unsupported protected-artifact credential mode.");
}

function takeEnvironmentCredential(keyMode, keyEnv, environment) {
  let name;
  if (keyMode === 1) name = keyEnv;
  else if (keyMode === 2) name = "JSCLOAK_PASSWORD";
  else if (keyMode === 3) name = "JSCLOAK_PRIVATE_KEYS";
  else throw new Error("Unsupported protected-artifact credential mode.");
  const value = environment[name];
  if (value !== undefined) delete environment[name];
  return { name, value };
}

function credentialHint(keyMode) {
  if (keyMode === 1) return "32-byte recovery key as 43-character unpadded base64url";
  if (keyMode === 2) return "passphrase encoded as 1–1024 UTF-8 bytes";
  if (keyMode === 3) return "JSON array of 1–16 unpadded base64url X25519 private keys";
  return "unsupported credential format";
}

function wipeCredentials(provider, credentials) {
  if (!credentials) return;
  const buffers = [];
  if (Buffer.isBuffer(credentials.key)) buffers.push(credentials.key);
  if (Buffer.isBuffer(credentials.password)) buffers.push(credentials.password);
  if (Array.isArray(credentials.privateKeys)) buffers.push(...credentials.privateKeys);
  for (const buffer of buffers) {
    if (!Buffer.isBuffer(buffer)) continue;
    try { if (provider && typeof provider.wipe === "function") provider.wipe(buffer); } catch {}
    buffer.fill(0);
  }
}

function wipeDek(provider, dek) {
  if (!Buffer.isBuffer(dek)) return;
  try { if (provider && typeof provider.wipe === "function") provider.wipe(dek); } catch {}
  dek.fill(0);
}

function parseRuntimeFlags(argv) {
  let remember = false;
  let forget = false;
  const retained = [];
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === "--remember") remember = true;
    else if (argv[i] === "--forget") forget = true;
    else retained.push(argv[i]);
  }
  if (remember && forget) {
    throw new Error("--remember and --forget cannot be used together.");
  }
  argv.splice(2, argv.length - 2, ...retained);
  return Object.freeze({ remember, forget });
}

async function resolveCredential({
  sealed,
  provider,
  cryptoApi,
  envelope,
  prompt,
  store,
  keyEnv = "JSCLOAK_KEY",
  environment = process.env,
  stderr = process.stderr,
  flags = { remember: false, forget: false },
}) {
  const parsed = envelope.parseEnvelope(sealed);
  const fingerprint = store.bundleFingerprint(parsed.bundleId);
  const environmentCredential = takeEnvironmentCredential(parsed.keyMode, keyEnv, environment);
  const environmentWasSupplied = environmentCredential.value !== undefined;

  if (flags.forget) {
    const result = store.forgetDek(fingerprint, provider);
    if (!result.available) {
      stderr.write("[jscloak] OS credential storage is unavailable; no saved key was removed.\n");
    } else if (result.deleted) {
      stderr.write("[jscloak] Removed the remembered key for bundle " + fingerprint + ".\n");
    } else {
      stderr.write("[jscloak] No remembered key exists for bundle " + fingerprint + ".\n");
    }
    return { forgotten: true, fingerprint, storeAvailable: result.available };
  }

  let opened = null;
  let usedStoredKey = false;
  const saved = store.getStoredDek(fingerprint, provider);
  if (saved.key) {
    try {
      opened = cryptoApi.openPayloadWithDek(sealed, saved.key, provider);
      usedStoredKey = true;
    } catch {
      // A stale or corrupted keyring value is not an authentication bypass.
      // Remove it where possible, then fall back to the original credential.
      try { store.forgetDek(fingerprint, provider); } catch {}
    } finally {
      wipeDek(provider, saved.key);
    }
  }
  if (opened) environmentCredential.value = undefined;

  if (!opened && environmentWasSupplied) {
    let credentials;
    try {
      credentials = parseCredential(
        parsed.keyMode, environmentCredential.value, environmentCredential.name, envelope
      );
    } finally {
      // Environment strings cannot be zeroed, but the loader can drop its
      // reference immediately after copying them into mutable credential buffers.
      environmentCredential.value = undefined;
    }
    try {
      opened = cryptoApi.openPayload(sealed, credentials, provider, { includeDek: true });
    } catch (error) {
      if (!error || error.code !== "ERR_JSCLOAK_UNLOCK_FAILED") throw error;
    } finally {
      wipeCredentials(provider, credentials);
    }
  }

  if (!opened) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const value = await prompt.promptCredential(
        fingerprint,
        credentialHint(parsed.keyMode)
      );
      if (value === null) break;
      let credentials;
      try {
        credentials = parseCredential(parsed.keyMode, value, environmentCredential.name, envelope);
        opened = cryptoApi.openPayload(sealed, credentials, provider, { includeDek: true });
        break;
      } catch (error) {
        if (error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED") continue;
        if (error && error.code === "ERR_JSCLOAK_CREDENTIAL_INPUT") {
          stderr.write("[jscloak] " + error.message + "\n");
          continue;
        }
        throw error;
      } finally {
        wipeCredentials(provider, credentials);
        if (Buffer.isBuffer(value)) value.fill(0);
      }
    }
  }

  if (!opened) {
    if (!environmentWasSupplied && !prompt.promptAvailable()) {
      const expectedEnv = parsed.keyMode === envelope.KEY_MODE_SYMMETRIC
        ? keyEnv
        : (parsed.keyMode === envelope.KEY_MODE_PASSWORD ? "JSCLOAK_PASSWORD" : "JSCLOAK_PRIVATE_KEYS");
      throw credentialInputError(
        "Set " + expectedEnv + " or run this artifact from a terminal to enter the credential interactively."
      );
    }
    const error = new Error(UNLOCK_FAILED_MESSAGE);
    error.code = "ERR_JSCLOAK_UNLOCK_FAILED";
    throw error;
  }

  let transferred = false;
  try {
    if (flags.remember && !usedStoredKey) {
      const accepted = await prompt.promptRemember(fingerprint);
      if (accepted === null) {
        stderr.write("[jscloak] No controlling terminal is available; the key was not remembered.\n");
      } else if (accepted) {
        const result = store.storeDek(fingerprint, opened.dataEncryptionKey, provider);
        if (!result.available || !result.stored) {
          stderr.write("[jscloak] OS credential storage is unavailable; the key was not remembered.\n");
        } else {
          stderr.write("[jscloak] Remembered the protected bundle key in OS credential storage.\n");
        }
      }
    }
    opened.fingerprint = fingerprint;
    opened.forgotten = false;
    transferred = true;
    return opened;
  } finally {
    wipeDek(provider, opened.dataEncryptionKey);
    delete opened.dataEncryptionKey;
    if (!transferred) wipeDek(provider, opened.plaintext);
  }
}

module.exports = {
  UNLOCK_FAILED_MESSAGE,
  credentialInputError,
  decodeBase64Url,
  parseCredential,
  takeEnvironmentCredential,
  credentialHint,
  wipeCredentials,
  wipeDek,
  parseRuntimeFlags,
  resolveCredential,
};
