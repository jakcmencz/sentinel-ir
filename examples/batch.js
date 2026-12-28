"use strict";

const fs = require("node:fs");
const { once } = require("node:events");
const { analyzeAsync, compress } = require("..");

async function analyzeFile(target, index) {
    let source;
    try {
        source = fs.readFileSync(target, "utf8");
    } catch (error) {
        return { target, error: "read", code: error.code || "UNKNOWN" };
    }

    try {
        const ir = compress(await analyzeAsync(source, { target }));
        // Keep diagnostics and signals intact even during a quick export lookup.
        if (index && ir.analysisStatus === "complete" && ir.world.risk === "low"
            && !ir.facts.riskSignals?.length) {
            return { target, language: ir.language, analysisStatus: ir.analysisStatus,
                risk: ir.world.risk, exports: ir.facts.exports || [] };
        }
        return ir;
    } catch {
        return { target, error: "analysis" };
    }
}

async function main(args) {
    const index = args[0] === "--index";
    if (index) args.shift();
    if (args[0] === "--") args.shift();
    else if (args[0]?.startsWith("-")) args = [];
    if (!args.length) {
        console.error("usage: node examples/batch.js [--index] [--] file ...");
        process.exitCode = 2;
        return;
    }
    for (const target of args) {
        const row = await analyzeFile(target, index);
        if (row.error) process.exitCode = 1;
        if (!process.stdout.write(JSON.stringify(row) + "\n")) {
            await once(process.stdout, "drain");
        }
    }
}

main(process.argv.slice(2)).catch(error => {
    console.error(error);
    process.exitCode = 1;
});
