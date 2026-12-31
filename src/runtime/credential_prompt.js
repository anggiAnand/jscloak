"use strict";

const fs = require("node:fs");
const tty = require("node:tty");

class PromptCancelledError extends Error {
  constructor(signal = null) {
    super(signal ? "Credential prompt cancelled by " + signal + "." : "Credential prompt cancelled.");
    this.name = "PromptCancelledError";
    this.code = "ERR_JSCLOAK_PROMPT_CANCELLED";
    this.signal = signal;
  }
}

function openControllingTerminal(platform = process.platform) {
  let inputFd = null;
  let outputFd = null;
  let input = null;
  let output = null;
  try {
    if (platform === "win32") {
      inputFd = fs.openSync("CONIN$", "r");
      outputFd = fs.openSync("CONOUT$", "w");
    } else {
      inputFd = fs.openSync("/dev/tty", "r");
      outputFd = fs.openSync("/dev/tty", "w");
    }
    input = new tty.ReadStream(inputFd);
    output = new tty.WriteStream(outputFd);
    if (!input.isTTY || !output.isTTY || typeof input.setRawMode !== "function") {
      const error = new Error("A controlling terminal is not available.");
      error.code = "ERR_JSCLOAK_TTY_UNAVAILABLE";
      throw error;
    }
    return { inputFd, outputFd, input, output };
  } catch (error) {
    if (input) input.destroy();
    else if (inputFd !== null) {
      try { fs.closeSync(inputFd); } catch {}
    }
    if (output && output !== input) output.destroy();
    else if (!output && outputFd !== null && outputFd !== inputFd) {
      try { fs.closeSync(outputFd); } catch {}
    }
    throw error;
  }
}

function promptLine(prompt, options = {}) {
  const maxBytes = options.maxBytes === undefined ? 4096 : options.maxBytes;
  if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > 4096) {
    throw new RangeError("Credential prompt byte limit must be between 1 and 4096.");
  }
  const echo = options.echo === true;
  const platform = options.platform || process.platform;
  const terminalFactory = options.terminalFactory || openControllingTerminal;

  return new Promise((resolve, reject) => {
    let terminal;
    let settled = false;
    let rawModeEnabled = false;
    let bytes = [];
    const signalHandlers = new Map();

    function write(value) {
      try { fs.writeSync(terminal.outputFd, value); } catch {}
    }

    function cleanup() {
      if (!terminal) return;
      for (const [signal, handler] of signalHandlers) {
        process.removeListener(signal, handler);
      }
      signalHandlers.clear();
      if (rawModeEnabled) {
        try { terminal.input.setRawMode(false); } catch {}
        rawModeEnabled = false;
      }
      for (let i = 0; i < bytes.length; i++) bytes[i] = 0;
      bytes.length = 0;
      try { terminal.input.pause(); } catch {}
      try { terminal.input.removeListener("data", onData); } catch {}
      try { terminal.input.removeListener("error", onError); } catch {}
      try { terminal.input.removeListener("end", onEnd); } catch {}
      try { terminal.input.destroy(); } catch {}
      try { terminal.output.destroy(); } catch {}
      terminal = null;
    }

    function finish(error, value) {
      if (settled) return;
      settled = true;
      if (error && terminal) write("\r\n");
      cleanup();
      if (error) reject(error);
      else resolve(value);
    }

    function onError(error) {
      finish(error);
    }

    function onEnd() {
      finish(new PromptCancelledError());
    }

    function eraseOneCodePoint() {
      while (bytes.length > 0 && (bytes[bytes.length - 1] & 0xc0) === 0x80) {
        bytes.pop();
      }
      if (bytes.length > 0) bytes.pop();
    }

    function onData(chunk) {
      const input = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      try {
        for (let i = 0; i < input.length && !settled; i++) {
          const value = input[i];
          if (value === 0x03) {
            finish(new PromptCancelledError("SIGINT"));
            return;
          }
          if (value === 0x04) {
            finish(new PromptCancelledError());
            return;
          }
          if (value === 0x0d || value === 0x0a) {
            write("\r\n");
            finish(null, Buffer.from(bytes));
            return;
          }
          if (value === 0x08 || value === 0x7f) {
            if (bytes.length > 0) {
              eraseOneCodePoint();
              if (echo) write("\b \b");
            }
            continue;
          }
          if (value < 0x20) continue;
          if (bytes.length >= maxBytes) {
            finish(Object.assign(new Error("Credential input exceeds the permitted length."), {
              code: "ERR_JSCLOAK_CREDENTIAL_INPUT",
            }));
            return;
          }
          bytes.push(value);
          if (echo) write(Buffer.from([value]));
        }
      } finally {
        input.fill(0);
      }
    }

    try {
      terminal = terminalFactory(platform);
      terminal.input.on("data", onData);
      terminal.input.on("error", onError);
      terminal.input.on("end", onEnd);
      for (const signal of (platform === "win32" ? ["SIGINT", "SIGTERM"] : ["SIGINT", "SIGTERM", "SIGHUP"])) {
        const handler = () => finish(new PromptCancelledError(signal));
        signalHandlers.set(signal, handler);
        process.once(signal, handler);
      }
      terminal.input.setRawMode(true);
      rawModeEnabled = true;
      write(prompt);
      terminal.input.resume();
    } catch (error) {
      finish(error);
    }
  });
}

function promptAvailable(options = {}) {
  const platform = options.platform || process.platform;
  const terminalFactory = options.terminalFactory || openControllingTerminal;
  let terminal;
  try {
    terminal = terminalFactory(platform);
    return true;
  } catch {
    return false;
  } finally {
    if (terminal) {
      try { terminal.input.destroy(); } catch {}
      try { terminal.output.destroy(); } catch {}
    }
  }
}

async function promptCredential(fingerprint, hint, options = {}) {
  const platform = options.platform || process.platform;
  try {
    return await promptLine(
      "Protected bundle " + fingerprint + "\n" +
      "Credential format: " + hint + "\n" +
      "Credential (input hidden; Ctrl-C cancels): ",
      { ...options, platform }
    );
  } catch (error) {
    if (error && (error.code === "ENOENT" || error.code === "ENXIO" ||
        error.code === "ENOTTY" || error.code === "ERR_JSCLOAK_TTY_UNAVAILABLE")) {
      return null;
    }
    throw error;
  }
}

async function promptRemember(fingerprint, options = {}) {
  const terminalFactory = options.terminalFactory || openControllingTerminal;
  const platform = options.platform || process.platform;
  let value;
  try {
    value = await promptLine(
      "Remember protected bundle " + fingerprint + " on this device? [y/N]: ",
      { ...options, platform, terminalFactory, maxBytes: 8, echo: true }
    );
  } catch (error) {
    if (error && error.code === "ERR_JSCLOAK_PROMPT_CANCELLED") throw error;
    if (error && (error.code === "ENOENT" || error.code === "ENXIO" ||
        error.code === "ENOTTY" || error.code === "ERR_JSCLOAK_TTY_UNAVAILABLE")) return null;
    return false;
  }
  try {
    return /^(y|yes)$/i.test(value.toString("utf8").trim());
  } finally {
    value.fill(0);
  }
}

module.exports = {
  PromptCancelledError,
  openControllingTerminal,
  promptLine,
  promptAvailable,
  promptCredential,
  promptRemember,
};

[executed on device: archlinux (f18e9b75-8635-47d1-906b-8bda4cddedc9)]