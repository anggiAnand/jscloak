"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");
const { buildCryptoProvider } = require("../../scripts/build-crypto-provider");
const { loadNativeProvider } = require("../../src/crypto/native_provider");
const { sealPayload, openPayload, generateRecoveryKey, sealPayloadWithGeneratedKey, UNLOCK_FAILED_MESSAGE } = require("../../src/crypto/crypto");
const envelope = require("../../src/crypto/envelope");

buildCryptoProvider();
const provider = loadNativeProvider();

const fromHex = (value) => Buffer.from(value, "hex");
const payload = Buffer.from("JSCloak encrypted VM image fixture v1.", "utf8");

test("Phase 3: v1 header encoding matches the canonical golden fixture", () => {
  const keyEnvelope = Buffer.from(Array.from({ length: 60 }, (_, index) => index));
  const header = envelope.encodeHeader({
    keyMode: envelope.KEY_MODE_SYMMETRIC,
    bundleId: Buffer.alloc(16, 0x11),
    payloadNonce: Buffer.alloc(12, 0x22),
    plaintextLength: 3,
    ciphertextLength: 3,
    keyEnvelope,
  });
  assert.equal(header.length, 128);
  assert.equal(
    header.toString("hex"),
    "4a53434c4f414b0001008000010001000100000011111111111111111111111111111111222222222222222222222222030000000000000003000000000000003c000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b"
  );

  const serialized = envelope.serializeEnvelope(header, Buffer.alloc(3 + 16));
  const parsed = envelope.parseEnvelope(serialized);
  assert.equal(parsed.formatVersion, 1);
  assert.equal(parsed.headerLength, 128);
  assert.equal(parsed.keyMode, envelope.KEY_MODE_SYMMETRIC);
  assert.equal(parsed.plaintextLength, 3);
  assert.equal(parsed.ciphertextLength, 3);
  assert.equal(parsed.keyEnvelope.length, 60);
});

test("Phase 3: parser rejects truncated and trailing data", () => {
  const keyEnvelope = Buffer.concat([Buffer.alloc(12), Buffer.alloc(48)]);
  const header = envelope.encodeHeader({
    keyMode: envelope.KEY_MODE_SYMMETRIC,
    bundleId: Buffer.alloc(16, 1),
    payloadNonce: Buffer.alloc(12, 2),
    plaintextLength: 4,
    ciphertextLength: 4,
    keyEnvelope,
  });
  const valid = Buffer.concat([header, Buffer.alloc(4 + 16)]);
  assert.throws(() => envelope.parseEnvelope(valid.subarray(0, valid.length - 1)), envelope.EnvelopeFormatError);
  assert.throws(() => envelope.parseEnvelope(Buffer.concat([valid, Buffer.from([0])])), envelope.EnvelopeFormatError);
  assert.throws(() => envelope.parseEnvelope(Buffer.alloc(20)), envelope.EnvelopeFormatError);
  const overflow = Buffer.from(valid);
  overflow.writeBigUInt64LE(BigInt(envelope.MAX_PAYLOAD_BYTES) + 1n, 48);
  assert.throws(() => envelope.parseEnvelope(overflow), envelope.EnvelopeFormatError);
});

test("Phase 3: parser rejects unknown versions, suites, flags, lengths, and compression", () => {
  const keyEnvelope = Buffer.concat([Buffer.alloc(12), Buffer.alloc(48)]);
  const header = envelope.encodeHeader({
    keyMode: envelope.KEY_MODE_SYMMETRIC,
    bundleId: Buffer.alloc(16, 1),
    payloadNonce: Buffer.alloc(12, 2),
    plaintextLength: 4,
    ciphertextLength: 4,
    keyEnvelope,
  });
  const valid = Buffer.concat([header, Buffer.alloc(20)]);
  const cases = [
    [8, 0x02, "format version"],
    [12, 0x02, "suite id"],
    [17, 0x01, "compression"],
    [18, 0x01, "reserved flags"],
    [10, 0x00, "header length"],
  ];
  for (const [offset, value] of cases) {
    const damaged = Buffer.from(valid);
    damaged[offset] = value;
    assert.throws(() => envelope.parseEnvelope(damaged), envelope.EnvelopeFormatError);
  }
});

test("Phase 3: parser rejects hostile KDF parameters and non-canonical recipients", () => {
  for (const [memoryKiB, passes, lanes] of [
    [300 * 1024, 3, 4], [64 * 1024 + 1, 1, 4], [64 * 1024, 5, 4],
  ]) {
    const passwordEnvelope = Buffer.alloc(88);
    passwordEnvelope.writeUInt32LE(memoryKiB, 16);
    passwordEnvelope.writeUInt32LE(passes, 20);
    passwordEnvelope.writeUInt32LE(lanes, 24);
    assert.throws(
      () => envelope.validateKeyEnvelope(envelope.KEY_MODE_PASSWORD, passwordEnvelope),
      envelope.EnvelopeFormatError
    );
  }
  assert.deepEqual(envelope.validateArgon2Params({ memoryKiB: 64 * 1024, passes: 4, lanes: 4 }), {
    memoryKiB: 64 * 1024, passes: 4, lanes: 4,
  });

  const recipientEnvelope = Buffer.alloc(4 + 2 * envelope.RECIPIENT_ENTRY_BYTES);
  recipientEnvelope[0] = 2;
  recipientEnvelope.fill(0x22, 4, 20);
  recipientEnvelope.fill(0x11, 4 + envelope.RECIPIENT_ENTRY_BYTES,
    4 + envelope.RECIPIENT_ENTRY_BYTES + 16);
  assert.throws(
    () => envelope.validateKeyEnvelope(envelope.KEY_MODE_RECIPIENTS, recipientEnvelope),
    envelope.EnvelopeFormatError
  );
});

test("Phase 4: native provider matches RFC 8439 ChaCha20-Poly1305", () => {
  const key = fromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const nonce = fromHex("070000004041424344454647");
  const aad = fromHex("50515253c0c1c2c3c4c5c6c7");
  const plain = Buffer.from(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
  );
  const expected = fromHex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
  );
  const sealed = provider.aeadEncrypt(key, nonce, aad, plain);
  assert.deepEqual(sealed, expected);
  assert.deepEqual(provider.aeadDecrypt(key, nonce, aad, sealed), plain);

  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 1;
  assert.throws(() => provider.aeadDecrypt(key, nonce, aad, tampered), /Authentication failed/);
});

test("Phase 4: native provider matches RFC 9180 HPKE Base-mode sequence zero", () => {
  const skE = fromHex("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
  const pkR = fromHex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
  const skR = fromHex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
  const info = fromHex("4f6465206f6e2061204772656369616e2055726e");
  const aad = fromHex("436f756e742d30");
  const plain = fromHex("4265617574792069732074727574682c20747275746820626561757479");
  const sealed = provider.hpkeSeal(skE, pkR, info, aad, plain);
  assert.equal(
    sealed.enc.toString("hex"),
    "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"
  );
  assert.equal(
    sealed.ciphertext.toString("hex"),
    "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"
  );
  assert.deepEqual(provider.hpkeOpen(sealed.enc, skR, info, aad, sealed.ciphertext), plain);

  const badTag = Buffer.from(sealed.ciphertext);
  badTag[badTag.length - 1] ^= 1;
  assert.throws(() => provider.hpkeOpen(sealed.enc, skR, info, aad, badTag), /Authentication failed/);

  const badAad = Buffer.from(aad);
  badAad[0] ^= 1;
  assert.throws(() => provider.hpkeOpen(sealed.enc, skR, info, badAad, sealed.ciphertext), /Authentication failed/);

  const badEnc = Buffer.from(sealed.enc);
  badEnc[0] ^= 1;
  assert.throws(() => provider.hpkeOpen(badEnc, skR, info, aad, sealed.ciphertext), /Authentication failed/);
});

test("Phase 4: Monocypher Argon2id matches PHC reference with the same no-extra-fields contract", () => {
  const password = Buffer.alloc(32, 1);
  const salt = Buffer.alloc(16, 2);
  const actual = provider.argon2id(password, salt, 32, 3, 4);
  assert.equal(
    actual.toString("hex"),
    "03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e"
  );
});

test("Phase 4: symmetric DEK mode round-trips and rejects wrong keys and tampering", () => {
  const key = crypto.randomBytes(32);
  const wrongKey = crypto.randomBytes(32);
  const sealed = sealPayload(payload, { mode: "key", key }, provider);
  const opened = openPayload(sealed, { mode: "key", key }, provider);
  assert.deepEqual(opened.plaintext, payload);
  assert.equal(opened.metadata.keyMode, envelope.KEY_MODE_SYMMETRIC);
  assert.throws(() => openPayload(sealed, { mode: "key", key: wrongKey }, provider),
    (error) => error.message === UNLOCK_FAILED_MESSAGE);

  const changedHeader = Buffer.from(sealed);
  changedHeader[20] ^= 1;
  assert.throws(() => openPayload(changedHeader, { mode: "key", key }, provider),
    (error) => error.message === UNLOCK_FAILED_MESSAGE);

  const changedTag = Buffer.from(sealed);
  changedTag[changedTag.length - 1] ^= 1;
  assert.throws(() => openPayload(changedTag, { mode: "key", key }, provider),
    (error) => error.message === UNLOCK_FAILED_MESSAGE);
});

test("Phase 4: password mode derives Argon2id KEK and round-trips", () => {
  const password = "correct horse battery staple — JSCloak";
  const sealed = sealPayload(payload, { mode: "password", password }, provider, {
    argon2: { memoryKiB: 32, passes: 3, lanes: 4 },
  });
  const opened = openPayload(sealed, { mode: "password", password }, provider);
  assert.deepEqual(opened.plaintext, payload);
  assert.equal(opened.metadata.keyMode, envelope.KEY_MODE_PASSWORD);
  assert.throws(
    () => openPayload(sealed, { mode: "password", password: "incorrect" }, provider),
    (error) => error.message === UNLOCK_FAILED_MESSAGE
  );

  const parsed = envelope.parseEnvelope(sealed);
  assert.equal(parsed.keyEnvelope.readUInt32LE(16), 32);
  assert.equal(parsed.keyEnvelope.readUInt32LE(20), 3);
  assert.equal(parsed.keyEnvelope.readUInt32LE(24), 4);
});

test("Phase 4: password mode default 64 MiB Argon2id profile round-trips", () => {
  const password = "argon2id-default-profile";
  const sealed = sealPayload(payload, { mode: "password", password }, provider);
  assert.deepEqual(openPayload(sealed, { mode: "password", password }, provider).plaintext, payload);
});

test("Phase 4: HPKE recipient mode supports multiple canonically ordered recipients", () => {
  const sk1 = crypto.randomBytes(32);
  const sk2 = crypto.randomBytes(32);
  const pk1 = provider.x25519Public(sk1);
  const pk2 = provider.x25519Public(sk2);
  const sealed = sealPayload(payload, { mode: "recipients", publicKeys: [pk2, pk1] }, provider);
  const parsed = envelope.parseEnvelope(sealed);
  assert.equal(parsed.keyMode, envelope.KEY_MODE_RECIPIENTS);
  assert.equal(parsed.keyEnvelope[0], 2);
  assert.deepEqual(openPayload(sealed, { mode: "recipients", privateKeys: [sk1] }, provider).plaintext, payload);
  assert.deepEqual(openPayload(sealed, { mode: "recipients", privateKeys: [sk2] }, provider).plaintext, payload);
  assert.throws(() => openPayload(sealed, {
    mode: "recipients",
    privateKeys: [crypto.randomBytes(32)],
  }, provider), (error) => error.message === UNLOCK_FAILED_MESSAGE);
  assert.throws(() => sealPayload(payload, {
    mode: "recipients",
    publicKeys: [pk1, pk1],
  }, provider), /Duplicate recipient/);
});


test("Phase 4: ephemeral HPKE sender keys are wiped on success and failure", () => {
  const recipientPrivateKey = crypto.randomBytes(32);
  const recipientPublicKey = provider.x25519Public(recipientPrivateKey);
  const successEphemeralKeys = [];
  const successProvider = Object.create(provider);
  Object.defineProperty(successProvider, "hpkeSeal", {
    value: (ephemeralPrivateKey, ...args) => {
      successEphemeralKeys.push(ephemeralPrivateKey);
      return provider.hpkeSeal(ephemeralPrivateKey, ...args);
    },
  });
  const successEnvelope = sealPayload(payload, {
    mode: "recipients",
    publicKeys: [recipientPublicKey],
  }, successProvider);
  assert.equal(successEphemeralKeys.length, 1);
  assert.equal(successEphemeralKeys[0].length, 32);
  assert.deepEqual(successEphemeralKeys[0], Buffer.alloc(32),
    "ephemeral sender private key must be wiped after successful HPKE sealing");
  assert.deepEqual(
    openPayload(successEnvelope, { mode: "recipients", privateKeys: [recipientPrivateKey] }, provider).plaintext,
    payload
  );

  const failedEphemeralKeys = [];
  const failingProvider = Object.create(provider);
  Object.defineProperty(failingProvider, "hpkeSeal", {
    value: (ephemeralPrivateKey) => {
      failedEphemeralKeys.push(ephemeralPrivateKey);
      throw new Error("synthetic HPKE provider failure");
    },
  });
  assert.throws(() => sealPayload(payload, {
    mode: "recipients",
    publicKeys: [recipientPublicKey],
  }, failingProvider), /synthetic HPKE provider failure/);
  assert.equal(failedEphemeralKeys.length, 1);
  assert.deepEqual(failedEphemeralKeys[0], Buffer.alloc(32),
    "ephemeral sender private key must be wiped when HPKE sealing fails");
});

test("Phase 4: credentials and secret keys are copied rather than mutating caller buffers", () => {
  const key = crypto.randomBytes(32);
  const original = Buffer.from(key);
  const sealed = sealPayload(payload, { mode: "key", key }, provider);
  assert.deepEqual(key, original);
  openPayload(sealed, { mode: "key", key }, provider);
  assert.deepEqual(key, original);
});

test("Phase 4: generated recovery key is returned separately and unlocks the artifact", () => {
  const recoveryKey = generateRecoveryKey();
  assert.equal(recoveryKey.length, 32);
  const result = sealPayloadWithGeneratedKey(payload, provider);
  assert.equal(result.recoveryKey.length, 32);
  assert.deepEqual(
    openPayload(result.envelope, { mode: "key", key: result.recoveryKey }, provider).plaintext,
    payload
  );
  assert.notEqual(result.envelope.includes(result.recoveryKey), true);
  provider.wipe(recoveryKey);
  provider.wipe(result.recoveryKey);
});

test("Phase 4: X25519 public-key derivation matches RFC 7748", () => {
  const privateKey = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
  assert.equal(provider.x25519Public(privateKey).toString("hex"), expected);
});

test("Phase 4: conflicting credential modes are rejected", () => {
  assert.throws(() => sealPayload(payload, {
    mode: "key",
    key: crypto.randomBytes(32),
    password: "not-allowed",
  }, provider), /Symmetric-key mode/);
});

test("Phase 4: empty AAD and HPKE info are valid byte strings", () => {
  const key = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const sealed = provider.aeadEncrypt(key, nonce, Buffer.alloc(0), payload);
  assert.deepEqual(provider.aeadDecrypt(key, nonce, Buffer.alloc(0), sealed), payload);

  const ephemeral = crypto.randomBytes(32);
  const recipient = crypto.randomBytes(32);
  const publicKey = provider.x25519Public(recipient);
  const hpke = provider.hpkeSeal(ephemeral, publicKey, Buffer.alloc(0), Buffer.alloc(0), payload);
  assert.deepEqual(
    provider.hpkeOpen(hpke.enc, recipient, Buffer.alloc(0), Buffer.alloc(0), hpke.ciphertext),
    payload
  );
});

test("Phase 3: genuine Uint8Array bounds are enforced before Buffer wrapping or copying", () => {
  const input = new Uint8Array(128);
  const originalFrom = Buffer.from;
  let bufferViewCreated = false;
  let copyAttempted = false;

  Buffer.from = function (value, ...args) {
    if (args.length === 2 && value instanceof ArrayBuffer) bufferViewCreated = true;
    if (args.length === 0 && ArrayBuffer.isView(value) && !Buffer.isBuffer(value)) {
      copyAttempted = true;
      throw new Error("unexpected Uint8Array copy");
    }
    return Reflect.apply(originalFrom, Buffer, [value, ...args]);
  };

  try {
    assert.throws(
      () => envelope.toEnvelopeBuffer(input, input.byteLength - 1),
      envelope.EnvelopeFormatError
    );
    assert.equal(bufferViewCreated, false, "oversized input must be rejected before Buffer view creation");
    assert.equal(copyAttempted, false, "oversized input must be rejected before Buffer copying");
  } finally {
    Buffer.from = originalFrom;
  }
});
