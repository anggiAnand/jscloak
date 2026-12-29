"use strict";

// All registered Phase 0–5 work has been replaced by completed evidence/tests.
// Keep this registry import stable; future approved TODOs can be added here.
const test = require("node:test");

const todos = [];

for (const [id, title] of todos) {
  test.todo("[" + id + "] " + title + " — details: tests/vm-conformance/TODO.md");
}
