#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { version } = require("../package.json");
const runner = readFileSync(require.resolve("../src/welllint/_adapter.py"), "utf8");
const python = process.env.WELLLINT_PYTHON || (process.platform === "win32" ? "python" : "python3");
const result = spawnSync(python, ["-IB", "-c", runner, version, ...process.argv.slice(2)], {
  stdio: "inherit",
  shell: false
});
if (result.error) {
  console.error("Could not launch Python. Set WELLLINT_PYTHON to the Welllint environment.");
}
process.exitCode = result.status ?? 2;
