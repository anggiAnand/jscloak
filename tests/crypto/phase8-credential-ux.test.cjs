"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { EventEmitter } = require("node:events");
const test = require("node:test");

const { protectProject } = require("../../jscloak");

const { sealPayload, openPayload, openPayloadWithDek, UNLOCK_FAILED_MESSAGE } = require("../../src/crypto/crypto");
const { loadNativeProvider } = require("../../src/crypto/native_provider");
const promptApi = require("../../src/runtime/credential_prompt");
const storeApi = require("../../src/runtime/credential_store");
const flowApi = require("../../src/runtime/credential_flow");
const envelope = require("../../src/crypto/envelope");

const provider = loadNativeProvider();

function makeFixture() {
  const credential = Buffer.alloc(32, 0x37);
  const plaintext = Buffer.from("phase eight credential UX fixture");
  const sealed = sealPayload(plaintext, { mode: "key", key: credential }, provider);
  return { credential, plaintext, sealed };
}

function fakePrompt(values = [], remember = false) {
  let index = 0;
  let credentialPrompts = 0;
  let rememberPrompts = 0;
  return {
    promptAvailable: () => true,
    promptCredential: async () => {
      credentialPrompts += 1;
      return index < values.length ? values[index++] : null;
    },
    promptRemember: async () => {
      rememberPrompts += 1;
      return remember;
    },
    get credentialPrompts() { return credentialPrompts; },
    get rememberPrompts() { return rememberPrompts; },
  };
}

function fakeStore(savedKey = null) {
  let key = savedKey ? Buffer.from(savedKey) : null;
  let stored = null;
  let deletes = 0;
  return {
    bundleFingerprint: () => "0123456789abcdef01234567",
    getStoredDek: () => ({ available: true, key: key ? Buffer.from(key) : null }),
    storeDek(_fingerprint, dek) {
      stored = Buffer.from(dek);
      return { available: true, stored: true };
    },
    forgetDek() {
      deletes += 1;
      if (key) key.fill(0);
      key = null;
      return { available: true, deleted: true };
    },
    get stored() { return stored; },
    get deletes() { return deletes; },
    cleanup() {
      if (key) key.fill(0);
      if (stored) stored.fill(0);
    },
  };
}

test("[PHASE-8] opt-in DEK export is copy-owned, and a stored DEK opens only the authenticated payload", () => {
  const fixture = makeFixture();
  let exported;
  let normal;
  let reopened;
  try {
    normal = openPayload(fixture.sealed, { mode: "key", key: fixture.credential }, provider);
    assert.equal(Object.hasOwn(normal, "dataEncryptionKey"), false);

    exported = openPayload(
      fixture.sealed,
      { mode: "key", key: fixture.credential },
      provider,
      { includeDek: true }
    );
    assert.equal(exported.dataEncryptionKey.length, 32);
    reopened = openPayloadWithDek(fixture.sealed, exported.dataEncryptionKey, provider);
    assert.deepEqual(reopened.plaintext, fixture.plaintext);

    const wrongDek = Buffer.alloc(32, 0x91);
    assert.throws(
      () => openPayloadWithDek(fixture.sealed, wrongDek, provider),
      (error) => error.code === "ERR_JSCLOAK_UNLOCK_FAILED"
    );
    wrongDek.fill(0);
  } finally {
    for (const result of [normal, exported, reopened]) {
      if (result && Buffer.isBuffer(result.plaintext)) result.plaintext.fill(0);
      if (result && Buffer.isBuffer(result.dataEncryptionKey)) result.dataEncryptionKey.fill(0);
    }
    fixture.credential.fill(0);
    fixture.plaintext.fill(0);
    fixture.sealed.fill(0);
  }
});

test("[PHASE-8] environment credentials are consumed and remembered only after successful authentication", async () => {
  const fixture = makeFixture();
  const environment = { JSCLOAK_KEY: fixture.credential.toString("base64url") };
  const store = fakeStore();
  const prompt = fakePrompt([], true);
  let opened;
  const stderr = { value: "", write(value) { this.value += value; } };
  try {
    opened = await flowApi.resolveCredential({
      sealed: fixture.sealed,
      provider,
      cryptoApi: require("../../src/crypto/crypto"),
      envelope,
      prompt,
      store,
      environment,
      stderr,
      flags: { remember: true, forget: false },
    });
    assert.deepEqual(opened.plaintext, fixture.plaintext);
    assert.equal(Object.hasOwn(opened, "dataEncryptionKey"), false,
      "the remembered DEK copy must be wiped and removed before the plaintext is handed to the loader");
    assert.equal(environment.JSCLOAK_KEY, undefined, "symmetric environment secret must be removed early");
    assert.equal(prompt.credentialPrompts, 0);
    assert.equal(prompt.rememberPrompts, 1);
    assert.ok(store.stored && store.stored.length === 32);
    assert.match(stderr.value, /Remembered the protected bundle key/);
  } finally {
    if (opened && Buffer.isBuffer(opened.plaintext)) opened.plaintext.fill(0);
    store.cleanup();
    fixture.credential.fill(0);
    fixture.plaintext.fill(0);
    fixture.sealed.fill(0);
  }
});

test("[PHASE-8] remembered DEK is tried before prompting and is bound to the bundle fingerprint", async () => {
  const fixture = makeFixture();
  const exported = openPayload(
    fixture.sealed,
    { mode: "key", key: fixture.credential },
    provider,
    { includeDek: true }
  );
  const store = fakeStore(exported.dataEncryptionKey);
  const prompt = fakePrompt([]);
  const environment = { JSCLOAK_KEY: "deliberately-invalid-but-unused" };
  let opened;
  try {
    opened = await flowApi.resolveCredential({
      sealed: fixture.sealed,
      provider,
      cryptoApi: require("../../src/crypto/crypto"),
      envelope,
      prompt,
      store,
      environment,
    });
    assert.deepEqual(opened.plaintext, fixture.plaintext);
    assert.equal(prompt.credentialPrompts, 0);
    assert.equal(environment.JSCLOAK_KEY, undefined,
      "environment secrets are removed even when the remembered key wins");
  } finally {
    if (opened && Buffer.isBuffer(opened.plaintext)) opened.plaintext.fill(0);
    if (exported.plaintext) exported.plaintext.fill(0);
    if (exported.dataEncryptionKey) exported.dataEncryptionKey.fill(0);
    store.cleanup();
    fixture.credential.fill(0);
    fixture.plaintext.fill(0);
    fixture.sealed.fill(0);
  }
});

test("[PHASE-8] two interactive retries are the hard limit after a bad environment credential", async () => {
  const fixture = makeFixture();
  const wrongCredential = Buffer.alloc(32, 0x99);
  const environment = { JSCLOAK_KEY: wrongCredential.toString("base64url") };
  const prompt = fakePrompt([
    wrongCredential.toString("base64url"),
    fixture.credential.toString("base64url"),
    fixture.credential.toString("base64url"),
  ]);
  const store = fakeStore();
  let opened;
  try {
    opened = await flowApi.resolveCredential({
      sealed: fixture.sealed,
      provider,
      cryptoApi: require("../../src/crypto/crypto"),
      envelope,
      prompt,
      store,
      environment,
    });
    assert.deepEqual(opened.plaintext, fixture.plaintext);
    assert.equal(prompt.credentialPrompts, 2, "there may be no third interactive attempt");
  } finally {
    if (opened && Buffer.isBuffer(opened.plaintext)) opened.plaintext.fill(0);
    wrongCredential.fill(0);
    store.cleanup();
    fixture.credential.fill(0);
    fixture.plaintext.fill(0);
    fixture.sealed.fill(0);
  }
});

test("[PHASE-8] exhausted wrong credentials produce one generic authentication failure", async () => {
  const fixture = makeFixture();
  const wrong = Buffer.alloc(32, 0x88);
  const environment = { JSCLOAK_KEY: wrong.toString("base64url") };
  const prompt = fakePrompt([wrong.toString("base64url"), wrong.toString("base64url"), wrong.toString("base64url")]);
  const store = fakeStore();
  try {
    await assert.rejects(
      flowApi.resolveCredential({
        sealed: fixture.sealed,
        provider,
        cryptoApi: require("../../src/crypto/crypto"),
        envelope,
        prompt,
        store,
        environment,
      }),
      (error) => error.code === "ERR_JSCLOAK_UNLOCK_FAILED" && error.message === UNLOCK_FAILED_MESSAGE
    );
    assert.equal(prompt.credentialPrompts, 2);
  } finally {
    wrong.fill(0);
    store.cleanup();
    fixture.credential.fill(0);
    fixture.plaintext.fill(0);
    fixture.sealed.fill(0);
  }
});

test("[PHASE-8] --forget deletes the remembered DEK and skips credential acquisition", async () => {
  const fixture = makeFixture();
  const store = fakeStore();
  const prompt = fakePrompt([]);
  const environment = { JSCLOAK_KEY: fixture.credential.toString("base64url") };
  let result;
  const stderr = { value: "", write(value) { this.value += value; } };
  try {
    result = await flowApi.resolveCredential({
      sealed: fixture.sealed,
      provider,
      cryptoApi: require("../../src/crypto/crypto"),
      envelope,
      prompt,
      store,
      environment,
      stderr,
      flags: { remember: false, forget: true },
    });
    assert.equal(result.forgotten, true);
    assert.equal(store.deletes, 1);
    assert.equal(prompt.credentialPrompts, 0);
    assert.match(stderr.value, /Removed the remembered key/);
  } finally {
    store.cleanup();
    fixture.credential.fill(0);
    fixture.plaintext.fill(0);
    fixture.sealed.fill(0);
  }
});

test("[PHASE-8] runtime flags consume only --remember/--forget and reject conflicting modes", () => {
  const argv = [process.execPath, "artifact.js", "--remember", "app-arg", "--verbose"];
  const flags = flowApi.parseRuntimeFlags(argv);
  assert.deepEqual(flags, { remember: true, forget: false });
  assert.deepEqual(argv, [process.execPath, "artifact.js", "app-arg", "--verbose"]);

  assert.throws(
    () => flowApi.parseRuntimeFlags([process.execPath, "artifact.js", "--remember", "--forget"]),
    /cannot be used together/
  );
});

test("[PHASE-8] Linux Secret Service adapter sends the DEK over stdin, never in process arguments", () => {
  const key = Buffer.alloc(32, 0xa6);
  const captured = [];
  let lookupOutput;
  const spawn = (command, args, options) => {
    captured.push({ command, args: [...args], input: options.input ? Buffer.from(options.input) : null });
    if (args[0] === "lookup") {
      lookupOutput = Buffer.from(key.toString("base64url") + "\n");
      return { status: 0, stdout: lookupOutput, stderr: Buffer.alloc(0) };
    }
    return { status: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) };
  };
  let fetched;
  try {
    const stored = storeApi.storeDek("0123456789abcdef01234567", key, null, { platform: "linux", spawn });
    assert.deepEqual(stored, { available: true, stored: true });
    assert.equal(captured[0].command, "secret-tool");
    assert.equal(captured[0].args.includes(key.toString("base64url")), false);
    assert.deepEqual(captured[0].input, Buffer.from(key.toString("base64url"), "ascii"),
      "the credential value is piped without adding a stored newline");

    const lookup = storeApi.getStoredDek("0123456789abcdef01234567", null, { platform: "linux", spawn });
    fetched = lookup.key;
    assert.equal(lookup.available, true);
    assert.deepEqual(fetched, key);
    assert.ok(lookupOutput.every((byte) => byte === 0),
      "the secret-tool child stdout buffer must be cleared after decoding");

    const removed = storeApi.forgetDek("0123456789abcdef01234567", null, { platform: "linux", spawn });
    assert.deepEqual(removed, { available: true, deleted: true });
    assert.equal(captured[2].args[0], "clear");
  } finally {
    key.fill(0);
    if (fetched) fetched.fill(0);
    if (lookupOutput) lookupOutput.fill(0);
    for (const call of captured) if (call.input) call.input.fill(0);
  }
});

test("[PHASE-8] base64url credential decoding rejects non-ASCII aliasing and non-canonical trailing bits", () => {
  const valid = Buffer.alloc(32, 0x41).toString("base64url");
  const decoded = flowApi.decodeBase64Url(valid, 32, "JSCLOAK_KEY");
  try {
    assert.deepEqual(decoded, Buffer.alloc(32, 0x41));
  } finally {
    decoded.fill(0);
  }
  assert.throws(
    () => flowApi.decodeBase64Url(valid.slice(0, -1) + String.fromCharCode(valid.charCodeAt(valid.length - 1) + 1), 32, "JSCLOAK_KEY"),
    (error) => error.code === "ERR_JSCLOAK_CREDENTIAL_INPUT"
  );
  assert.throws(
    () => flowApi.decodeBase64Url(valid.slice(0, -1) + String.fromCharCode(0x141), 32, "JSCLOAK_KEY"),
    (error) => error.code === "ERR_JSCLOAK_CREDENTIAL_INPUT"
  );
});

test("[PHASE-8] missing Secret Service reports unavailable without a file fallback", () => {
  const result = storeApi.storeDek(
    "0123456789abcdef01234567",
    Buffer.alloc(32, 1),
    null,
    { platform: "linux", spawn: () => ({ error: new Error("ENOENT"), status: null }) }
  );
  assert.deepEqual(result, { available: false, stored: false });
});

function fakeTerminal(chunks = []) {
  const input = new EventEmitter();
  input.isTTY = true;
  const rawMode = [];
  input.setRawMode = (enabled) => rawMode.push(enabled);
  input.resume = () => {
    for (const chunk of chunks) setImmediate(() => input.emit("data", Buffer.from(chunk)));
  };
  input.pause = () => {};
  input.destroy = () => {};
  const output = { destroy() {} };
  const inputFd = fs.openSync(os.devNull, "r");
  const outputFd = fs.openSync(os.devNull, "w");
  return { input, output, inputFd, outputFd, rawMode };
}

test("[PHASE-8] hidden controlling-terminal prompt restores raw mode and handles Ctrl-C", async () => {
  const terminal = fakeTerminal(["secret", "\r"]);
  try {
    const value = await promptApi.promptLine("Credential: ", {
      terminalFactory: () => terminal,
      platform: "linux",
      maxBytes: 32,
    });
    assert.deepEqual(value, Buffer.from("secret"));
    assert.deepEqual(terminal.rawMode, [true, false]);
    value.fill(0);
  } finally {
    try { fs.closeSync(terminal.inputFd); } catch {}
    try { fs.closeSync(terminal.outputFd); } catch {}
  }

  const tooLong = fakeTerminal(["toolong"]);
  try {
    await assert.rejects(
      promptApi.promptLine("Credential: ", {
        terminalFactory: () => tooLong,
        platform: "linux",
        maxBytes: 3,
      }),
      (error) => error.code === "ERR_JSCLOAK_CREDENTIAL_INPUT"
    );
    assert.deepEqual(tooLong.rawMode, [true, false]);
  } finally {
    try { fs.closeSync(tooLong.inputFd); } catch {}
    try { fs.closeSync(tooLong.outputFd); } catch {}
  }

  const cancelled = fakeTerminal([Buffer.from([0x03])]);
  try {
    await assert.rejects(
      promptApi.promptLine("Credential: ", {
        terminalFactory: () => cancelled,
        platform: "linux",
      }),
      (error) => error.code === "ERR_JSCLOAK_PROMPT_CANCELLED"
    );
    assert.deepEqual(cancelled.rawMode, [true, false]);
  } finally {
    try { fs.closeSync(cancelled.inputFd); } catch {}
    try { fs.closeSync(cancelled.outputFd); } catch {}
  }
});

test("[PHASE-8] Windows Credential Manager and macOS Keychain adapters preserve the provider contract", () => {
  const fingerprint = "0123456789abcdef01234567";
  const expected = Buffer.alloc(32, 0x7d);
  const calls = [];
  const fakeProvider = {
    credentialStoreGet(value) {
      calls.push(["get", value]);
      return Buffer.from(expected);
    },
    credentialStoreSet(value, dek) {
      calls.push(["set", value, Buffer.from(dek)]);
      return true;
    },
    credentialStoreDelete(value) {
      calls.push(["delete", value]);
      return true;
    },
  };
  let saved;
  try {
    for (const platform of ["win32", "darwin"]) {
      saved = storeApi.getStoredDek(fingerprint, fakeProvider, { platform });
      assert.deepEqual(saved, { available: true, key: expected });
      saved.key.fill(0);
      saved = null;

      assert.deepEqual(
        storeApi.storeDek(fingerprint, expected, fakeProvider, { platform }),
        { available: true, stored: true }
      );
      assert.deepEqual(
        storeApi.forgetDek(fingerprint, fakeProvider, { platform }),
        { available: true, deleted: true }
      );
    }
    assert.deepEqual(calls.map((entry) => entry[0]), [
      "get", "set", "delete", "get", "set", "delete",
    ]);
  } finally {
    if (saved && saved.key) saved.key.fill(0);
    expected.fill(0);
    for (const entry of calls) {
      if (Buffer.isBuffer(entry[2])) entry[2].fill(0);
    }
  }

  assert.deepEqual(
    storeApi.getStoredDek(fingerprint, null, { platform: "win32" }),
    { available: false, key: null }
  );
  assert.deepEqual(
    storeApi.storeDek(fingerprint, Buffer.alloc(32), null, { platform: "darwin" }),
    { available: false, stored: false }
  );
});

test("[PHASE-8] generated loader leaves piped application stdin/stdout intact and --forget skips VM execution", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase8_e2e_"));
  const key = Buffer.alloc(32, 0x49);
  const input = path.join(dir, "app.js");
  const artifact = path.join(dir, "app_locked.js");
  try {
    fs.writeFileSync(input,
      "var piped = require('node:fs').readFileSync(0, 'utf8');\n" +
      "console.log('APP_STDOUT:' + piped.trim());\n",
      "utf8"
    );

    protectProject(input, artifact, {
      profile: "native",
      lockedMode: "key",
      recoveryKey: key,
      quiet: true,
    });

    const executed = spawnSync(process.execPath, [artifact], {
      cwd: dir,
      input: "piped-application-data\n",
      encoding: "utf8",
      timeout: 60000,
      detached: true,
      env: {
        ...process.env,
        JSCLOAK_KEY: key.toString("base64url"),
      },
    });
    assert.equal(executed.status, 0, executed.stderr);
    assert.match(executed.stdout, /APP_STDOUT:piped-application-data/);
    assert.doesNotMatch(executed.stdout, /Protected bundle|Credential format|Credential \(input hidden/);
    assert.doesNotMatch(executed.stderr, /Protected bundle|Credential format|Credential \(input hidden/);

    if (process.platform === "linux") {
      const bin = path.join(dir, "bin");
      fs.mkdirSync(bin);
      const log = path.join(dir, "secret-tool.log");
      const secretTool = path.join(bin, "secret-tool");
      fs.writeFileSync(secretTool, [
        "#!/bin/sh",
        `printf '%s\\n' "$*" > "$SECRET_TOOL_TEST_LOG"`,
        "exit 0",
      ].join("\n") + "\n", { mode: 0o700 });

      const forgotten = spawnSync(process.execPath, [artifact, "--forget"], {
        cwd: dir,
        input: "must-not-reach-app\n",
        encoding: "utf8",
        timeout: 60000,
        detached: true,
        env: {
          ...process.env,
          PATH: bin + path.delimiter + process.env.PATH,
          SECRET_TOOL_TEST_LOG: log,
        },
      });
      assert.equal(forgotten.status, 0, forgotten.stderr);
      assert.equal(forgotten.stdout, "");
      assert.match(forgotten.stderr, /Removed the remembered key for bundle/);
      assert.match(fs.readFileSync(log, "utf8"), /^clear service com\.jscloak\.protected-artifact\.v1 bundle [a-f0-9]{24}/);
    }
  } finally {
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-8] native credential-store exports match platform-specific adapter availability", () => {
  assert.equal(typeof provider.credentialStoreSet, "function");
  assert.equal(typeof provider.credentialStoreGet, "function");
  assert.equal(typeof provider.credentialStoreDelete, "function");

  // Linux uses Secret Service through secret-tool; the native addon deliberately
  // has no credential backend there. Windows/macOS have real OS-backed methods,
  // so this test must not write or delete an entry in the developer's keychain.
  if (process.platform === "linux") {
    const id = "0123456789abcdef01234567";
    assert.equal(provider.credentialStoreGet(id), null);
    assert.equal(provider.credentialStoreSet(id, Buffer.alloc(32)), false);
    assert.equal(provider.credentialStoreDelete(id), false);
  } else {
    assert.ok(process.platform === "win32" || process.platform === "darwin");
  }
});
