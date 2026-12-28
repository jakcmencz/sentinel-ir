"use strict";

// Run manually. Timings depend on the machine and should never gate CI.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { performance } = require("node:perf_hooks");

const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "ir-bench-"));
const files = Array.from({ length: 20 }, (_, i) => "item" + i + ".js");
function run(example, args) {
    return execFileSync(process.execPath, [path.join(__dirname, "../examples", example), ...args],
        { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
}

const methods = {
    single: () => files.map(file => JSON.parse(run("basic.js", [file]))),
    batch: () => run("batch.js", files).trimEnd().split("\n").map(line => JSON.parse(line))
};
const times = { single: [], batch: [] };
try {
    files.forEach((file, i) => fs.writeFileSync(path.join(cwd, file), 'export const item' + i + ' = x => x + ' + i + ';'));
    for (let i = 0; i < 5; i++) {
        const results = {};
        for (const key of i % 2 ? ["batch", "single"] : ["single", "batch"]) {
            const start = performance.now();
            results[key] = methods[key]();
            times[key].push(Math.round(performance.now() - start));
        }
        assert.deepEqual(results.batch, results.single);
    }
    const median = values => [...values].sort((a, b) => a - b)[2];
    console.log(JSON.stringify({ node: process.version, files: files.length, milliseconds: times,
        medianMs: { single: median(times.single), batch: median(times.batch) } }));
} finally {
    fs.rmSync(cwd, { recursive: true, force: true });
}
