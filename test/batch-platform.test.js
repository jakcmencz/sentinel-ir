"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const script = path.resolve(__dirname, "../examples/batch.js");

function project(t) {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "ir project "));
    t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
    function write(file, source = "export const answer = 42;\r\n") {
        const target = path.join(cwd, file);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, source);
        return target;
    }
    function run(args, status = 0, command = process.execPath) {
        const result = spawnSync(command, command === process.execPath ? [script, ...args] : args,
            { cwd, encoding: "utf8", timeout: 30000, maxBuffer: 2 ** 20 });
        assert.ifError(result.error);
        assert.equal(result.status, status, result.stderr);
        assert.ok(result.stdout.endsWith("\n"));
        return result.stdout.trimEnd().split(/\r?\n/).map(line => JSON.parse(line));
    }
    return { write, run };
}

test("batch preserves absolute and relative paths with spaces, Unicode and punctuation", t => {
    const { write, run } = project(t);
    const file = path.join("Můj projekt", "část & (1) [β] 🚀.js");
    const absolute = write(file);
    const rows = run(["--index", absolute, file]);
    assert.deepEqual(rows.map(row => row.target), [absolute, file]);
    for (const row of rows) assert.deepEqual(row.exports, ["answer"]);
});

test("batch handles a UTF-8 BOM, CRLF and mixed-case extensions in one process", t => {
    const { write, run } = project(t);
    write("test.Ts", "\uFEFFexport const val: number = 1;\r\n");
    write("view.TSX", "export const App = () => <div/>;\r\n");
    write("lib.Rs", "pub fn add() {}\r\n");
    const rows = run(["test.Ts", "view.TSX", "lib.Rs"]);
    assert.deepEqual(rows.map(row => row.language), ["typescript", "tsx", "rust"]);
    assert.deepEqual(rows[0].facts.exports, ["val"]);
    for (const row of rows) assert.equal(row.analysisStatus, "complete");
});

test("batch reports the correct CRLF error line then parses the next Python file", t => {
    const { write, run } = project(t);
    write("bad.PY", "a = 1\r\nb = 2\r\ndef f(:\r\n");
    write("good.py", "def f():\r\n    return 42\r\n");
    const [bad, good] = run(["--index", "bad.PY", "good.py"]);
    assert.equal(bad.analysisStatus, "incomplete");
    assert.equal(bad.facts.parseError.line, 3);
    assert.equal(good.analysisStatus, "complete");
    assert.equal(good.language, "python");
});

test("batch recognizes workflow files through native path separators", t => {
    const { write, run } = project(t);
    const workflow = path.join(".github", "workflows", "ci.yml");
    write(workflow, "name: CI\r\n");
    const [row] = run(["--index", workflow]);
    assert.equal(row.analysisStatus, "incomplete");
    assert.match(row.facts.reason, /CI pipeline configuration/);
    assert.equal(row.mission.target, workflow);
});

test("batch reports a directory read error and continues with an empty file", t => {
    const { write, run } = project(t);
    const file = path.join("folder", "empty.js");
    write(file, "");
    const [bad, good] = run(["folder", file], 1);
    assert.equal(bad.error, "read");
    assert.equal(bad.target, "folder");
    assert.ok(bad.code);
    assert.equal(good.analysisStatus, "complete");
    assert.equal(good.summary.size, 0);
});

test("batch preserves all JSONL records beyond a typical pipe buffer", t => {
    const { write, run } = project(t);
    write("a.js");
    write("b.js", "export const other = 1;");
    const paths = Array.from({ length: 512 }, (_, i) => i % 2 ? "b.js" : "a.js");
    const rows = run(paths);
    assert.deepEqual(rows.map(row => row.mission.target), paths);
    rows.forEach((row, i) => assert.deepEqual(row.facts.exports, [i % 2 ? "other" : "answer"]));
});

if (process.platform === "win32") {
    test("Windows: drive paths work with native and forward slashes", t => {
        const { write, run } = project(t);
        const file = write(path.join("nested", "answer.js"));
        assert.match(file, /^[a-z]:/i);
        const paths = [file, file.replaceAll("\\", "/")];
        assert.deepEqual(run(paths).map(row => row.mission.target), paths);
    });

    test("Windows: explicit absolute path beyond MAX_PATH reaches the parser", t => {
        const { write, run } = project(t);
        const file = write(path.join(...Array(6).fill("a".repeat(48)), "long.js"));
        assert.ok(file.length > 260);
        const [row] = run(["--index", file]);
        assert.equal(row.target, file);
        assert.deepEqual(row.exports, ["answer"]);
    });

    test("Windows: PowerShell passes an array of literal Unicode paths and preserves exit 1", t => {
        const { write, run } = project(t);
        write("žluťoučký & [1].js");
        write("last.js");
        write("check.ps1", [
            "param([string]$NodeExe, [string]$Batch)",
            "$files = @('žluťoučký & [1].js', 'missing.js', 'last.js')",
            "& $NodeExe $Batch --index -- @files",
            "exit $LASTEXITCODE"
        ].join("\r\n"));
        const rows = run(["-NoProfile", "-NonInteractive", "-File", "check.ps1",
            process.execPath, script], 1, "pwsh.exe");
        assert.deepEqual(rows.map(row => row.target), ["žluťoučký & [1].js", "missing.js", "last.js"]);
        assert.equal(rows[1].code, "ENOENT");
        assert.deepEqual(rows[2].exports, ["answer"]);
    });

    test("Windows: cmd.exe respects quoted filenames and the option delimiter", t => {
        const { write, run } = project(t);
        write("-a & b.js");
        write("check.cmd", '@echo off\r\n"%~1" "%~2" --index -- "-a & b.js"\r\nexit /b %errorlevel%\r\n');
        const [row] = run(["/d", "/c", "check.cmd", process.execPath, script], 0, "cmd.exe");
        assert.equal(row.target, "-a & b.js");
        assert.deepEqual(row.exports, ["answer"]);
    });
}
