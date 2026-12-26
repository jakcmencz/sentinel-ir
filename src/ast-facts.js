/**
 * SENTINEL AUTONOMOUS AGENT SYSTEM
 * MODULE: libs/core/ast-facts.js
 *
 * Purpose:
 * Extract STRUCTURAL FACTS from the tree-sitter AST instead of guessing them
 * from substrings. Sentinel-IR used to answer "does this file touch the
 * network?" with `content.includes("axios")`, which reads an Express server as
 * network-free and a function called `evaluate` as `eval`. Everything here is
 * derived from real nodes: a call is a call_expression, a route is a call on
 * `app`/`router`/`server` with a string path, an env read is a member access on
 * `process.env`.
 *
 * JavaScript
 *      ↓
 * TreeParser (tree-sitter)
 *      ↓
 * AstFacts   <- this module: routes / exports / imports / env / calls / risk
 *      ↓
 * Sentinel-IR
 *
 * Deterministic, local and dependency-free (tree-sitter is already a runtime
 * dependency). No network, no LLM, no I/O.
 */

const TreeParser = require("./tree-parser");
const { named, codeText, withoutComments } = require("./ir-text");

const ROUTE_HOSTS = new Set(["app", "router", "server", "api"]);
const ROUTE_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "options", "all"]);

const FS_WRITE = new Set([
    "writeFile", "writeFileSync", "appendFile", "appendFileSync", "mkdir", "mkdirSync",
    "copyFile", "copyFileSync", "rename", "renameSync", "createWriteStream", "write",
    "writeSync", "chmod", "chmodSync", "symlink", "symlinkSync",
    // fs-extra
    "outputFile", "outputFileSync", "outputJson", "outputJsonSync", "outputJSON", "outputJSONSync",
    "writeJson", "writeJsonSync", "writeJSON", "writeJSONSync", "copy", "copySync", "move", "moveSync",
    "ensureDir", "ensureDirSync", "mkdirs", "mkdirsSync", "mkdirp", "mkdirpSync", "ensureFile",
    "ensureFileSync", "createFile", "createFileSync", "ensureLink", "ensureLinkSync",
    "ensureSymlink", "ensureSymlinkSync"
]);
const FS_DELETE = new Set([
    "rm", "rmSync", "rmdir", "rmdirSync", "unlink", "unlinkSync", "truncate", "truncateSync",
    // fs-extra
    "remove", "removeSync", "emptyDir", "emptyDirSync", "emptydir", "emptydirSync"
]);
const FS_READ = new Set([
    "readFile", "readFileSync", "readdir", "readdirSync", "existsSync", "stat", "statSync",
    "createReadStream", "realpathSync", "access", "accessSync", "open", "openSync",
    // fs-extra
    "readJson", "readJsonSync", "readJSON", "readJSONSync", "pathExists", "pathExistsSync"
]);

const HTTP_CLIENTS = new Set(["axios", "got", "superagent", "request"]);
const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "request"]);
const NODE_HTTP = new Set(["http", "https", "http2"]);

const SPAWN_FUNCTIONS = new Set([
    "exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork", "execFileAsync"
]);

// `regex.exec(input)` and `cluster.fork()` share their names with the
// child_process API, so these two are only process spawning when the callee is
// bound to a spawning module. The rest of SPAWN_FUNCTIONS is unambiguous enough
// to flag on the bare name.
const SPAWN_ONLY_WHEN_BOUND = new Set(["exec", "fork"]);

const SPAWN_MODULES = new Set([
    "child_process", "node:child_process", "cross-spawn", "execa", "shelljs", "zx"
]);

const FS_MODULES = new Set([
    "fs", "node:fs", "fs/promises", "node:fs/promises", "fs-extra", "fs-extra/esm", "graceful-fs"
]);
const FS_BINDING_SPEC = {
    modules: FS_MODULES,
    functions: new Set([...FS_WRITE, ...FS_DELETE, ...FS_READ]),
    submodules: new Set(["promises"]),
    factories: new Set()
};
const SPAWN_BINDING_SPEC = {
    modules: SPAWN_MODULES, functions: SPAWN_FUNCTIONS, submodules: new Set(), factories: new Set()
};

// Outbound HTTP through a bound module: const net = require("https"); net.get(u),
// require("axios").post(u), import { request } from "undici", got(u), axios.create().get(u).
const NET_MODULES = new Set([
    "http", "https", "http2", "node:http", "node:https", "node:http2", "axios", "got", "superagent",
    "request", "node-fetch", "undici", "cross-fetch", "isomorphic-fetch", "ky", "needle",
    // DNS queries, raw TCP/TLS/UDP sockets and e-mail also carry data out (0.5.28).
    "dns", "node:dns", "dns/promises", "node:dns/promises", "net", "node:net", "tls", "node:tls",
    "dgram", "node:dgram", "nodemailer",
    // WebSocket clients connect when constructed: new WebSocket(url) from "ws" (0.5.31).
    "ws", "isomorphic-ws", "websocket", "socket.io-client", "faye-websocket"
]);
// Request-making methods from the clients' docs; helpers such as axios.isAxiosError,
// axios.CancelToken, got.mergeOptions or undici.setGlobalDispatcher are not requests.
const NET_FUNCTIONS = new Set([
    ...HTTP_METHODS, "options", "del", "fetch", "connect", "stream", "pipeline", "upgrade",
    "postForm", "putForm", "patchForm", "paginate",
    "createConnection", "createSocket", "createTransport", "sendMail"
]);
// A DNS query names what it asks for: dns.resolve(token + ".evil.example") sends the token.
const DNS_FUNCTIONS = new Set([
    "lookup", "lookupService", "resolve", "resolve4", "resolve6", "resolveAny", "resolveCaa", "resolveCname",
    "resolveMx", "resolveNaptr", "resolveNs", "resolvePtr", "resolveSoa", "resolveSrv", "resolveTxt", "reverse"
]);
for (const name of DNS_FUNCTIONS) NET_FUNCTIONS.add(name);
// got.paginate.all(u) / got.paginate.each(u)
const NET_PAGINATE = new Set(["all", "each"]);
const NET_BINDING_SPEC = {
    modules: NET_MODULES,
    functions: NET_FUNCTIONS,
    // { promises } from "dns" is dns/promises
    submodules: new Set(["default", "promises"]),
    factories: new Set(["create", "extend", "agent"])
};
// Promise callbacks that receive the module: import("fs").then(m => m.rmSync(p))
const MODULE_CALLBACKS = new Set(["then"]);

const CHILD_PROCESS_MODULES = new Set(["child_process", "node:child_process"]);
// node:vm compiles and runs source text, the same capability as eval.
const VM_MODULES = new Set(["vm", "node:vm"]);
// A module loaded from a URL or inline source is code the file does not contain.
const REMOTE_SPECIFIER = /^(https?|data|blob):/i;
// Objects whose properties reach process, require, eval or Function.
const GLOBAL_HOSTS = new Set(["global", "globalThis", "window", "self", "process", "module"]);
const SENSITIVE_GLOBALS = new Set(["process", "require", "eval", "Function", "mainModule", "binding", "dlopen", "constructor"]);
// Calls that turn encoded data into a name: String.fromCharCode(...), atob(...).
const NAME_DECODERS = /^(String\.fromCharCode|String\.fromCodePoint|atob|unescape|decodeURIComponent|decodeURI|Buffer\.from|escape)$/;

// Modules whose exports load or call native code: FFI, raw memory, .node addon loaders.
const NATIVE_MODULES = new Set([
    "ffi-napi", "ffi", "node-ffi", "koffi", "ref-napi", "ref", "ffi-rs",
    "bun:ffi", "bindings", "node-gyp-build"
]);

// process.dlopen loads a shared library; process.binding exposes Node internals
// (process.binding("spawn_sync") spawns without child_process).
const NATIVE_PROCESS_METHODS = new Set(["dlopen", "binding", "_linkedBinding"]);
const PROCESS_MODULES = new Set(["process", "node:process"]);
const PROCESS_OBJECTS = new Set(["process", "globalThis.process", "global.process"]);

const CRYPTO_METHODS = new Set([
    "createHash", "createHmac", "createCipheriv", "createDecipheriv", "pbkdf2", "pbkdf2Sync",
    "scrypt", "scryptSync", "randomBytes", "randomUUID", "sign", "verify", "timingSafeEqual",
    "publicEncrypt", "privateDecrypt", "generateKeyPairSync"
]);

const SECRETISH = /(token|secret|signature|api[_-]?key|apikey|password|passwd|credential|auth|hmac|digest)/i;

// Files whose content is a credential: registry, cloud, Git, Vault, database and SSH tokens or
// keys, and the MCP / AI-agent configs that hold API keys. Matched on the path the code spells
// out (~/.aws/credentials, path.join(home, ".npmrc")); the file itself is never read.
const CREDENTIAL_FILE = new RegExp([
    /(^|\/)(\.npmrc|\.yarnrc\.yml|\.pypirc|[._]netrc|\.git-credentials|\.vault-token|\.pgpass|\.my\.cnf)$/,
    /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(_sk)?$/,
    /(^|\/)\.aws\/credentials$|(^|\/)\.docker\/config\.json$|(^|\/)\.kube\/config$/,
    /(^|\/)\.cargo\/credentials(\.toml)?$|(^|\/)\.config\/gh\/hosts\.yml$|(^|\/)\.gem\/credentials$/,
    /(^|\/)application_default_credentials\.json$|(^|\/)\.azure\/(accesstokens\.json|msal_token_cache\.(json|bin))$/,
    /(^|\/)(\.cursor|\.vscode)\/mcp\.json$|(^|\/)\.mcp\.json$|(^|\/)claude_desktop_config\.json$|(^|\/)\.claude\/settings(\.local)?\.json$/,
    /(^|\/)\.ssh\/[^/]+\.pem$/
].map(r => r.source).join("|"), "i");
const CREDENTIAL_FRAGMENTS = 40;

// fs calls that return what the file holds; existsSync, stat or readdir do not.
const FS_CONTENT_READ = new Set([
    "readFile", "readFileSync", "createReadStream", "readJson", "readJsonSync", "readJSON", "readJSONSync",
    // fs.openSync(file) + fs.readSync(fd, buf) reads it as well (0.5.31).
    "open", "openSync", "copyFile", "copyFileSync", "cp", "cpSync"
]);
const PIECE_SEARCH_NODES = 200;

// Nodes of one path expression's own syntax read before giving up; what a name stands for
// is bounded separately by PIECE_SEARCH_NODES.
const PATH_SYNTAX_NODES = 4000;

// Up to CREDENTIAL_FRAGMENTS string pieces of a path expression, in source order: the last ones
// (read right to left), or the first ones. expand(node, depth) returns the node's piece (a string)
// or the { node, depth } entries inside it in source order. cut: the syntax budget ran out.
function pathPieces(start, expand, fromEnd) {
    const out = [];
    const stack = start ? [{ node: start, depth: 0 }] : [];
    let syntax = 0, values = 0;
    while (stack.length && out.length < CREDENTIAL_FRAGMENTS) {
        const { node, depth } = stack.pop();
        if (depth === 0 ? ++syntax > PATH_SYNTAX_NODES : ++values > PIECE_SEARCH_NODES) {
            if (depth === 0) return { pieces: fromEnd ? out.reverse() : out, cut: true };
            continue;
        }
        const found = expand(node, depth);
        if (typeof found === "string") out.push(found);
        else if (fromEnd) for (const next of found) stack.push(next);
        else for (let i = found.length - 1; i >= 0; i--) stack.push(found[i]);
    }
    return { pieces: fromEnd ? out.reverse() : out, cut: false };
}

// The credential file a path expression names. The file name ends the path, so the last pieces
// are checked first; a path too long to read to its start is also checked from the start
// ('/home/u/.npmrc' + '' + '' + ...).
function credentialFileAt(start, expand) {
    const last = pathPieces(start, expand, true);
    return credentialFileOf(last.pieces) || (last.cut ? credentialFileOf(pathPieces(start, expand, false).pieces) : null);
}

// The credential file a JavaScript path expression names; a name stands for what is assigned to it.
function credentialFileIn(start) {
    return credentialFileAt(start, (node, depth) => {
        if (!node || FUNCTION_LITERALS.has(node.type)) return [];
        if (node.type === "string_fragment") return text(node);
        if (node.type === "identifier") return depth < 3 ? assignedValues(node).slice(0, 3).map(value => ({ node: value, depth: depth + 1 })) : [];
        return (named(node) || []).map(child => ({ node: child, depth }));
    });
}

// process.env.NPM_TOKEN or process.env["API_KEY"] inside an expression, also through a name
// assigned from it: the secret a DNS query would spell out. Returns the variable, or null.
function envSecretIn(start) {
    const stack = [{ node: start, depth: 0 }];
    for (let seen = 0; stack.length && seen < PIECE_SEARCH_NODES; seen++) {
        const { node, depth } = stack.pop();
        if (!node || FUNCTION_LITERALS.has(node.type)) continue;
        const object = field(node, "object");
        if ((node.type === "member_expression" || node.type === "subscript_expression") && object && isProcessEnv(object)) {
            const name = node.type === "member_expression" ? text(field(node, "property")) : stringLiteral(field(node, "index"));
            if (name && SECRETISH.test(name)) return `process.env.${name}`;
        }
        const next = node.type === "identifier" ? (depth < 3 ? assignedValues(node).slice(0, 3) : []) : (named(node) || []);
        const nextDepth = node.type === "identifier" ? depth + 1 : depth;
        for (let i = next.length - 1; i >= 0; i--) stack.push({ node: next[i], depth: nextDepth });
    }
    return null;
}

// The credential file named by the pieces of a path, or null: ["~/.aws/", "credentials"] or
// [home, ".npmrc"] joined the way path.join would, backslashes as slashes. Pieces after the
// file name (format!("{}/.ssh/id_rsa", home) with home = var("HOME")) do not hide it.
function credentialFileOf(fragments) {
    let path = "";
    for (let i = 0; i < fragments.length; i++) {
        path = `${path}/${fragments[i]}`.replace(/\\/g, "/").replace(/\/{2,}/g, "/").replace(/\/\.\//g, "/");
        // keyPath + ".pub" names the public key next to it.
        if (String(fragments[i + 1] ?? "").startsWith(".")) continue;
        const found = CREDENTIAL_FILE.exec(path);
        if (found) return found[0].replace(/^\//, "");
    }
    return null;
}

// ---------------------------------------------------------------------------
// Small AST helpers
// ---------------------------------------------------------------------------

function walk(node, visit) {
    if (!node) return;
    visit(node);
    const children = named(node) || node.children || [];
    for (const child of children) walk(child, visit);
}

function text(node) {
    return node && typeof node.text === "string" ? node.text : "";
}

function line(node) {
    const row = node?.startPosition?.row;
    return typeof row === "number" ? row + 1 : null;
}

function field(node, name) {
    if (!node || typeof node.childForFieldName !== "function") return null;
    try {
        return node.childForFieldName(name);
    } catch {
        return null;
    }
}

function stringLiteral(node) {
    if (!node) return null;
    if (node.type === "string" || node.type === "template_string") {
        const raw = text(node);
        return raw.replace(/^["'`]/, "").replace(/["'`]$/, "");
    }
    return null;
}

// A string the source spells out, also when it is cut into pieces:
// "child_" + "process", `child_process`, ("vm"). Template strings with ${...} are not.
function constantString(node, depth = 0) {
    if (!node || depth > 50) return null;
    if (node.type === "string") return stringLiteral(node);
    if (node.type === "template_string") {
        return (named(node) || []).some(child => child.type === "template_substitution") ? null : stringLiteral(node);
    }
    if (node.type === "parenthesized_expression") return constantString((named(node) || [])[0], depth + 1);
    if (node.type === "binary_expression" && text(node.children?.[1]) === "+") {
        const left = constantString(field(node, "left"), depth + 1);
        const right = left === null ? null : constantString(field(node, "right"), depth + 1);
        return left === null || right === null ? null : left + right;
    }
    return null;
}

// The index of obj[...] is built at run time from encoded or split pieces:
// "pro" + "cess", String.fromCharCode(114, 101), atob("ZXZhbA=="), [..].join("").
function isObfuscatedName(node, depth = 0) {
    if (!node || depth > 50) return false;
    if (node.type === "parenthesized_expression") return isObfuscatedName((named(node) || [])[0], depth + 1);
    if (node.type === "binary_expression" && text(node.children?.[1]) === "+") {
        return constantString(node) !== null ||
            isObfuscatedName(field(node, "left"), depth + 1) || isObfuscatedName(field(node, "right"), depth + 1);
    }
    if (node.type === "call_expression") {
        const callee = field(node, "function");
        const name = exprText(callee).replace(/\s+/g, "");
        if (NAME_DECODERS.test(name)) return true;
        if (callee?.type === "member_expression" && ["join", "reverse", "toString", "replace", "split", "map"].includes(text(field(callee, "property")))) {
            return isObfuscatedName(field(callee, "object"), depth + 1) || field(callee, "object")?.type === "array" ||
                field(callee, "object")?.type === "call_expression";
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// TypeScript
//
// The TypeScript grammars reuse the JavaScript node types and add type-only
// syntax. None of the node types below exist in the JavaScript grammar, so the
// helpers are no-ops for JavaScript input.
// ---------------------------------------------------------------------------

// `x as T`, `x satisfies T`, `x!`, `<T>x`: the runtime value is the inner expression.
const TS_WRAPPERS = new Set([
    "as_expression", "satisfies_expression", "non_null_expression", "type_assertion"
]);

// Subtrees that only describe types and never run.
const TYPE_ONLY_NODES = new Set([
    "type_annotation", "type_alias_declaration", "interface_declaration",
    "type_arguments", "type_parameters", "implements_clause", "ambient_declaration"
]);

function tsInner(node) {
    const children = named(node) || [];
    return node.type === "type_assertion" ? children[children.length - 1] : children[0];
}

// Strips TypeScript wrappers, and parentheses that only hold one, from an
// expression: `(cp as any)` -> `cp`, `cp!` -> `cp`.
function unwrapTypeOnly(node) {
    let current = node;
    while (current) {
        if (TS_WRAPPERS.has(current.type)) {
            current = tsInner(current);
            continue;
        }
        if (current.type === "parenthesized_expression") {
            const children = named(current) || [];
            if (children.length === 1 && TS_WRAPPERS.has(children[0].type)) {
                current = children[0];
                continue;
            }
        }
        return current;
    }
    return current;
}

function hasTypeWrapper(node) {
    let current = node;
    while (current) {
        if (unwrapTypeOnly(current) !== current) return true;
        if (current.type !== "member_expression" && current.type !== "subscript_expression") {
            return false;
        }
        current = field(current, "object");
    }
    return false;
}

// Source text of an expression without TypeScript wrappers in its object
// chain, so `(fs as any).promises` reads as `fs.promises`. Plain JavaScript is
// returned unchanged.
function exprText(node) {
    if (!hasTypeWrapper(node)) return withoutComments(node);
    const inner = unwrapTypeOnly(node);
    if (inner !== node) return exprText(inner);
    if (node.type === "member_expression") {
        return `${exprText(field(node, "object"))}.${text(field(node, "property"))}`;
    }
    const index = field(node, "index");
    return `${exprText(field(node, "object"))}[${text(index)}]`;
}

// `import type { X } from "m"`: erased at compile time, no runtime import.
function isTypeOnlyImport(node) {
    return (node.children || []).some(child => child.type === "type" && !child.isNamed);
}

// `import { type X } from "m"`: this one binding is erased.
function isTypeOnlySpecifier(node) {
    return (node.children || []).some(child => child.type === "type" && !child.isNamed);
}

// `import cp = require("child_process")`: a runtime require in TypeScript.
function importRequireClauseOf(node) {
    return (named(node) || []).find(child => child.type === "import_require_clause") || null;
}

// Like walk(), but skips type-only syntax so `typeof import("fs")` in a type
// position is not read as a runtime import.
// A stack, not recursion, so deeply nested blocks do not overflow the call stack.
function walkRuntime(root, visit) {
    const stack = root ? [root] : [];
    while (stack.length) {
        const node = stack.pop();
        visit(node);
        let children = named(node) || node.children || [];
        if (node.type === "as_expression" || node.type === "satisfies_expression") {
            children = children.slice(0, 1);
        } else if (node.type === "type_assertion") {
            children = children.slice(-1);
        }
        for (let i = children.length - 1; i >= 0; i--) {
            if (!TYPE_ONLY_NODES.has(children[i].type)) stack.push(children[i]);
        }
    }
}

// A call target split into `object.property`, e.g. fs.writeFileSync or
// crypto.createHmac. `object` is null for a bare identifier call like eval(x).
// require(m), import(m), and the same loader reached through module.require(m),
// require.main.require(m) or process.mainModule.require(m).
const REQUIRE_HOSTS = new Set(["module", "require.main", "process.mainModule", "module.parent", "require.cache"]);
function isImporter(object, property) {
    if (!object) return property === "require" || property === "import";
    return property === "require" && REQUIRE_HOSTS.has(object.replace(/\s+|\?/g, ""));
}

function callTarget(callNode) {
    const callee = unwrapTypeOnly(field(callNode, "function") || (named(callNode) || [])[0]);
    if (!callee) return { object: null, property: null, raw: "" };

    // `import("child_process")` is its own node type, not an identifier.
    if (callee.type === "identifier" || callee.type === "import") {
        return { object: null, property: text(callee), raw: text(callee) };
    }

    if (callee.type === "member_expression") {
        const object = field(callee, "object");
        const property = field(callee, "property");
        // Normalise chains (crypto.createHmac(...).update(...)) to their tail
        // object text so `fs.promises.writeFile` still reads as filesystem.
        return {
            object: object ? exprText(object).split("\n")[0] : null,
            property: property ? text(property) : null,
            raw: exprText(callee).split("\n")[0]
        };
    }

    if (callee.type === "subscript_expression") {
        const object = field(callee, "object");
        const index = field(callee, "index");
        return {
            object: object ? exprText(object).split("\n")[0] : null,
            property: stringLiteral(index),
            raw: exprText(callee).split("\n")[0]
        };
    }

    return { object: null, property: null, raw: withoutComments(callee).split("\n")[0] };
}

function args(callNode) {
    const list = field(callNode, "arguments");
    return list ? (named(list) || []) : [];
}

function rootObjectOf(objectText) {
    return String(objectText || "").split(".")[0].replace(/\(.*$/, "").trim();
}


// Resolve whether a bare dynamic-code name is shadowed by a local binding.
// This is a conservative AST-based scope check, not a complete JS resolver.
const FUNCTION_SCOPE_TYPES = new Set([
    "function_declaration", "function_expression", "arrow_function",
    "generator_function_declaration", "generator_function", "method_definition",
    // A class static block is its own var scope too.
    "class_static_block"
]);

const LEXICAL_SCOPE_TYPES = new Set([
    "program", "statement_block", "switch_body", "catch_clause",
    "for_statement", "for_in_statement", "for_of_statement"
]);

function bindingPatternHasName(node, name) {
    if (!node) return false;

    if (node.type === "identifier" ||
        node.type === "shorthand_property_identifier_pattern") {
        return nameMatches(text(node), name);
    }

    // TypeScript parameter: only its pattern declares a binding, not its type
    // or default value.
    if (node.type === "required_parameter" || node.type === "optional_parameter") {
        return bindingPatternHasName(field(node, "pattern"), name);
    }

    // Default parameter: only its left side declares a binding.
    if (node.type === "assignment_pattern") {
        const left = field(node, "left") ||
            (named(node) || [])[0];
        return bindingPatternHasName(left, name);
    }

    // Object destructuring: the value side is the bound name.
    if (node.type === "pair_pattern") {
        const value = field(node, "value");
        const children = named(node) || [];
        return bindingPatternHasName(
            value || children[children.length - 1], name
        );
    }

    return (named(node) || []).some(
        child => bindingPatternHasName(child, name)
    );
}

function declarationNameIs(node, name) {
    return nameMatches(text(field(node, "name")), name);
}

function lexicalDeclarationHasName(node, name) {
    if (!node) return false;

    if (node.type === "variable_declarator") {
        return bindingPatternHasName(field(node, "name"), name);
    }

    if (FUNCTION_SCOPE_TYPES.has(node.type) ||
        node.type === "class_expression") {
        return false;
    }

    return (named(node) || []).some(
        child => lexicalDeclarationHasName(child, name)
    );
}


function importStatementHasBinding(statement, name) {
    const requireClause = importRequireClauseOf(statement);
    if (requireClause) {
        const local = (named(requireClause) || []).find(child => child.type === "identifier");
        return Boolean(local && nameMatches(text(local), name));
    }

    const clause = (named(statement) || []).find(
        child => child.type === "import_clause"
    );

    if (!clause) return false;

    for (const child of named(clause) || []) {
        // Default import: import Function from "module"
        if (child.type === "identifier" && nameMatches(text(child), name)) {
            return true;
        }

        // Namespace import: import * as Function from "module"
        if (child.type === "namespace_import") {
            const children = named(child) || [];
            const local = field(child, "alias") ||
                children[children.length - 1];

            if (local && nameMatches(text(local), name)) return true;
        }

        // Named imports: import { run as Function } from "module"
        if (child.type === "named_imports") {
            for (const specifier of named(child) || []) {
                if (specifier.type !== "import_specifier") continue;

                const children = named(specifier) || [];
                const local = field(specifier, "alias") ||
                    (children.length >= 2
                        ? children[children.length - 1]
                        : field(specifier, "name") || children[0]);

                if (local && nameMatches(text(local), name)) return true;
            }
        }
    }

    return false;
}

// `name` is a string, or a callback that is given every candidate name and
// returns whether it matches.
function nameMatches(value, name) {
    return typeof name === "function" ? name(value) : value === name;
}

// Scope binding checks are pure for a given tree. Each scope's bindings are
// collected once per analysis; looking up every name with a fresh walk made a
// large file cost references x scope size.
let bindingCache = null;
// Name -> values assigned to it anywhere in the file (const f = v; f = v), not scope-checked.
let declCache = null;
// Per name: what hiddenCallee / isFunctionConstructorRef found through its assigned values.
let resolvedCache = null;
let plainCache = null;
// Per scope and name: the value of its single const declarator (constDeclaredIn).
let constCache = null;
let parentCache = null;

// tree-sitter finds a node's parent by walking down from the root, so asking
// for it at every level of deep code is quadratic. Each node's parent is
// looked up once per analysis.
function parentOf(node) {
    if (!node) return null;
    if (!parentCache) return node.parent || null;
    const key = `${node.id}:${node.type}:${node.startIndex}:${node.endIndex}`;
    let hit = parentCache.get(key);
    if (hit === undefined) {
        hit = node.parent || null;
        parentCache.set(key, hit);
    }
    return hit;
}

function cachedBinding(kind, scope, name, scan) {
    if (!bindingCache || !scope || typeof name !== "string") return scan(scope, name);
    const key = `${kind}:${scope.type}:${scope.startIndex}:${scope.endIndex}`;
    let names = bindingCache.get(key);
    if (!names) {
        // Same walk as a failed lookup, recording every name it compares.
        names = new Set();
        scan(scope, value => {
            names.add(value);
            return false;
        });
        bindingCache.set(key, names);
    }
    return names.has(name);
}

function lexicalScopeHasBinding(scope, name) {
    return cachedBinding("lex", scope, name, scannedLexicalScopeHasBinding);
}

function scannedLexicalScopeHasBinding(scope, name) {
    if (scope.type === "catch_clause") {
        const parameter = field(scope, "parameter") ||
            (named(scope) || []).find(
                child => child.type === "identifier" ||
                         child.type === "catch_formal_parameter"
            );

        if (bindingPatternHasName(parameter, name)) return true;
    }

    function scan(node) {
        for (const child of named(node) || []) {
            if (child.type === "import_statement" &&
                importStatementHasBinding(child, name)) {
                return true;
            }
            if (FUNCTION_SCOPE_TYPES.has(child.type)) {
                if (child.type === "function_declaration" &&
                    declarationNameIs(child, name)) {
                    return true;
                }
                continue;
            }

            if (child.type === "class_declaration" ||
                child.type === "abstract_class_declaration" ||
                child.type === "enum_declaration") {
                if (declarationNameIs(child, name)) return true;
                continue;
            }

            // These create their own lexical scopes.
            if (LEXICAL_SCOPE_TYPES.has(child.type)) continue;

            if (child.type === "lexical_declaration" &&
                lexicalDeclarationHasName(child, name)) {
                return true;
            }

            if (scan(child)) return true;
        }

        return false;
    }

    return scan(scope);
}

function varScopeHasBinding(scope, name) {
    return cachedBinding("var", scope, name, scannedVarScopeHasBinding);
}

function scannedVarScopeHasBinding(scope, name) {
    function declaredWithVar(declarator) {
        let parent = parentOf(declarator);

        while (parent && parent !== scope) {
            if (parent.type === "lexical_declaration") return false;
            if (parent.type === "variable_declaration") return true;
            parent = parentOf(parent);
        }

        return false;
    }

    // A stack, not recursion: deeply nested blocks would overflow the call stack.
    const stack = [scope];
    while (stack.length) {
        for (const child of named(stack.pop()) || []) {
            // A nested function has its own var scope.
            if (FUNCTION_SCOPE_TYPES.has(child.type)) continue;

            if (child.type === "variable_declarator") {
                if (typeof name === "function") {
                    const found = [];
                    bindingPatternHasName(field(child, "name"), value => {
                        found.push(value);
                        return false;
                    });
                    if (found.length && declaredWithVar(child)) {
                        if (found.some(value => name(value))) return true;
                    }
                } else if (bindingPatternHasName(field(child, "name"), name) &&
                    declaredWithVar(child)) {
                    return true;
                }
                continue;
            }

            stack.push(child);
        }
    }

    return false;
}

function functionScopeHasBinding(scope, name) {
    return cachedBinding("fun", scope, name, scannedFunctionScopeHasBinding);
}

function scannedFunctionScopeHasBinding(scope, name) {
    // A method name is a property name, not a lexical binding.
    // Named function declarations and expressions do create bindings.
    if (
        ["function_declaration", "function_expression",
         "generator_function_declaration", "generator_function"]
            .includes(scope.type) &&
        declarationNameIs(scope, name)
    ) {
        return true;
    }

    const parameters = field(scope, "parameters") ||
        field(scope, "parameter");

    if (bindingPatternHasName(parameters, name)) return true;

    for (const child of named(scope) || []) {
        if (child.type === "formal_parameters" &&
            bindingPatternHasName(child, name)) {
            return true;
        }
    }

    return varScopeHasBinding(scope, name);
}

function isNameShadowed(reference, name) {
    let current = reference;

    while (current) {
        if (FUNCTION_SCOPE_TYPES.has(current.type) &&
            functionScopeHasBinding(current, name)) {
            return true;
        }

        if (LEXICAL_SCOPE_TYPES.has(current.type) &&
            lexicalScopeHasBinding(current, name)) {
            return true;
        }

        // Top-level var declarations also shadow the global name.
        if (current.type === "program" &&
            varScopeHasBinding(current, name)) {
            return true;
        }

        current = parentOf(current);
    }

    return false;
}


function isUnshadowedGlobalThis(node) {
    const callee = unwrapTypeOnly(node);
    if (!callee ||
        (callee.type !== "member_expression" &&
         callee.type !== "subscript_expression")) {
        return false;
    }

    const receiver = unwrapTypeOnly(field(callee, "object"));

    return receiver?.type === "identifier" &&
        text(receiver) === "globalThis" &&
        !isNameShadowed(receiver, "globalThis");
}




// Experimental V3: scope-aware alias tracking with control-flow joins.
// This remains a conservative approximation, not a complete JS interpreter.

const EVAL_ALIAS_LOOP_TYPES = new Set([
    "while_statement",
    "do_statement",
    "for_statement",
    "for_in_statement",
    "for_of_statement"
]);


function evalAliasSameNode(a, b) {
    return Boolean(
        a &&
        b &&
        a.type === b.type &&
        a.startIndex === b.startIndex &&
        a.endIndex === b.endIndex
    );
}

function evalAliasNodeIndex(nodes, target) {
    return (nodes || []).findIndex(
        candidate => evalAliasSameNode(candidate, target)
    );
}


function evalAliasIfParts(node) {
    const children = named(node) || [];
    const alternative = field(node, "alternative") ||
        children.find(child => child.type === "else_clause") || null;
    const condition = field(node, "condition") ||
        children.find(child => child.type === "parenthesized_expression") ||
        null;
    const consequence = field(node, "consequence") ||
        children.find(child =>
            !evalAliasSameNode(child, alternative) &&
            !evalAliasSameNode(child, condition)
        ) || null;

    return { condition, consequence, alternative };
}
function evalAliasLoopBody(node) {
    const children = named(node);
    const body = field(node, "body");

    if (body) return body;
    if (node.type === "do_statement") return children[0] || null;

    return children[children.length - 1] || null;
}


function evalAliasLoopCondition(node) {
    const condition = field(node, "condition");
    if (condition) return condition;

    const body = evalAliasLoopBody(node);
    const children = named(node) || [];

    return children.find(
        child => !evalAliasSameNode(child, body)
    ) || null;
}
function evalAliasTryParts(node) {
    const children = named(node) || [];

    return {
        body: children.find(child => child.type === "statement_block") || null,
        catcher: children.find(child => child.type === "catch_clause") || null,
        finalizer: children.find(child => child.type === "finally_clause") || null
    };
}

function evalAliasFunctionPath(node) {
    return cachedNodePath("fn", node, current =>
        FUNCTION_SCOPE_TYPES.has(current.type) ? [spawnScopeKey(current)] : []
    );
}

// Paths are built from the nearest ancestor whose path is already known, so
// deep code does not rebuild the same prefix for every node inside it.
let pathCache = null;

function cachedNodePath(kind, node, step) {
    const cache = pathCache || new Map();
    const keyOf = current => `${kind}:${current.id}:${current.type}:${current.startIndex}:${current.endIndex}`;
    const chain = [];
    let base = [];
    let current = node;

    while (current) {
        const hit = cache.get(keyOf(current));
        if (hit) {
            base = hit;
            break;
        }
        chain.push(current);
        current = parentOf(current);
    }

    let path = base;
    for (let i = chain.length - 1; i >= 0; i--) {
        path = path.concat(step(chain[i], parentOf(chain[i])));
        cache.set(keyOf(chain[i]), path);
    }

    return path;
}

function evalAliasSameFunctionContext(a, b) {
    const left = evalAliasFunctionPath(a);
    const right = evalAliasFunctionPath(b);

    return left.length === right.length &&
        left.every((entry, index) => entry === right[index]);
}

function evalAliasExecutionPath(node) {
    return cachedNodePath("exec", node, (child, parent) => {
        const path = [];

        if (parent && parent.type === "if_statement") {
            const parts = evalAliasIfParts(parent);

            if (
                parts.alternative &&
                child.startIndex >= parts.alternative.startIndex &&
                child.endIndex <= parts.alternative.endIndex
            ) {
                path.push(`if:${spawnScopeKey(parent)}:else`);
            } else if (
                parts.consequence &&
                child.startIndex >= parts.consequence.startIndex &&
                child.endIndex <= parts.consequence.endIndex
            ) {
                path.push(`if:${spawnScopeKey(parent)}:then`);
            }
        } else if (
            parent &&
            parent.type === "switch_body" &&
            (child.type === "switch_case" ||
             child.type === "switch_default")
        ) {
            path.push(
                `switch:${spawnScopeKey(parent)}:case:${child.startIndex}`
            );
        } else if (parent && parent.type === "try_statement") {
            const branch =
                child.type === "catch_clause" ? "catch" :
                child.type === "finally_clause" ? "finally" : "try";

            path.push(`try:${spawnScopeKey(parent)}:${branch}`);
        } else if (parent && EVAL_ALIAS_LOOP_TYPES.has(parent.type)) {
            const body = evalAliasLoopBody(parent);

            if (
                body &&
                child.startIndex >= body.startIndex &&
                child.endIndex <= body.endIndex
            ) {
                path.push(`loop:${spawnScopeKey(parent)}`);
            }
        }

        if (FUNCTION_SCOPE_TYPES.has(child.type)) {
            path.push(`fn:${spawnScopeKey(child)}`);
        }

        return path;
    });
}

function evalAliasPathIsVisible(eventPath, referencePath) {
    if (eventPath.length > referencePath.length) return false;

    return eventPath.every(
        (entry, index) => entry === referencePath[index]
    );
}

function evalAliasEnclosingSwitchCase(node) {
    let current = node;

    while (current) {
        if (
            current.type === "switch_case" ||
            current.type === "switch_default"
        ) {
            return current;
        }

        if (current.type === "switch_statement") return null;
        current = parentOf(current);
    }

    return null;
}


function evalAliasTopLevelChild(node, ancestor) {
    let current = node;

    while (
        current &&
        parentOf(current) &&
        !evalAliasSameNode(parentOf(current), ancestor)
    ) {
        current = parentOf(current);
    }

    return current && evalAliasSameNode(parentOf(current), ancestor)
        ? current
        : null;
}
function evalAliasSwitchExitStatement(node) {
    return node && [
        "break_statement",
        "continue_statement",
        "return_statement",
        "throw_statement"
    ].includes(node.type);
}


function evalAliasSwitchFallthroughVisible(eventNode, reference) {
    if (
        !eventNode ||
        !reference ||
        !evalAliasSameFunctionContext(eventNode, reference)
    ) {
        return false;
    }

    const sourceCase = evalAliasEnclosingSwitchCase(eventNode);
    const targetCase = evalAliasEnclosingSwitchCase(reference);

    if (
        !sourceCase ||
        !targetCase ||
        evalAliasSameNode(sourceCase, targetCase)
    ) {
        return false;
    }

    const body = parentOf(sourceCase);

    if (
        !body ||
        !evalAliasSameNode(body, parentOf(targetCase)) ||
        body.type !== "switch_body"
    ) {
        return false;
    }

    const cases = (named(body) || []).filter(
        child =>
            child.type === "switch_case" ||
            child.type === "switch_default"
    );

    const sourceIndex = evalAliasNodeIndex(cases, sourceCase);
    const targetIndex = evalAliasNodeIndex(cases, targetCase);

    if (sourceIndex < 0 || targetIndex <= sourceIndex) return false;

    const sourceChildren = named(sourceCase) || [];
    const sourceChild = evalAliasTopLevelChild(eventNode, sourceCase);
    const eventIndex = evalAliasNodeIndex(sourceChildren, sourceChild);

    if (eventIndex < 0) return false;

    for (let i = 0; i < eventIndex; i++) {
        if (evalAliasSwitchExitStatement(sourceChildren[i])) return false;
    }

    for (let i = eventIndex + 1; i < sourceChildren.length; i++) {
        if (evalAliasSwitchExitStatement(sourceChildren[i])) return false;
    }

    for (let i = sourceIndex + 1; i < targetIndex; i++) {
        if (
            (named(cases[i]) || []).some(
                evalAliasSwitchExitStatement
            )
        ) {
            return false;
        }
    }

    return true;
}
function evalAliasEnclosingTryStatement(node) {
    let current = node;

    while (current) {
        if (current.type === "try_statement") return current;
        current = parentOf(current);
    }

    return null;
}


function evalAliasTryCatchCanFlow(eventNode, reference) {
    if (
        !eventNode ||
        !reference ||
        !evalAliasSameFunctionContext(eventNode, reference)
    ) {
        return false;
    }

    const sourceTry = evalAliasEnclosingTryStatement(eventNode);
    const targetTry = evalAliasEnclosingTryStatement(reference);

    if (
        !sourceTry ||
        !targetTry ||
        !evalAliasSameNode(sourceTry, targetTry)
    ) {
        return false;
    }

    const parts = evalAliasTryParts(sourceTry);

    if (!parts.body || !parts.catcher) return false;

    if (
        eventNode.startIndex < parts.body.startIndex ||
        eventNode.endIndex > parts.body.endIndex ||
        reference.startIndex < parts.catcher.startIndex ||
        reference.endIndex > parts.catcher.endIndex
    ) {
        return false;
    }

    const statements = named(parts.body) || [];
    const sourceStatement = evalAliasTopLevelChild(
        eventNode,
        parts.body
    );
    const sourceIndex = evalAliasNodeIndex(statements, sourceStatement);

    if (sourceIndex < 0) return false;

    for (let i = 0; i < sourceIndex; i++) {
        if (evalAliasSwitchExitStatement(statements[i])) return false;
    }

    for (let i = sourceIndex + 1; i < statements.length; i++) {
        const statement = statements[i];

        if (statement.type === "throw_statement") return true;

        if (
            statement.type === "return_statement" ||
            statement.type === "break_statement" ||
            statement.type === "continue_statement"
        ) {
            return false;
        }
    }

    return false;
}
function evalAliasEventVisible(event, reference, referencePath) {
    if (evalAliasPathIsVisible(event.contextPath, referencePath)) {
        return true;
    }

    if (!event.node) return false;

    if (evalAliasSwitchFallthroughVisible(event.node, reference)) {
        return true;
    }

    if (!evalAliasTryCatchCanFlow(event.node, reference)) {
        return false;
    }

    const tryNode = evalAliasEnclosingTryStatement(event.node);
    const tryKey = spawnScopeKey(tryNode);

    const eventPath = event.contextPath.filter(
        entry => entry !== `try:${tryKey}:try`
    );

    const catchPath = referencePath.filter(
        entry => entry !== `try:${tryKey}:catch`
    );

    return evalAliasPathIsVisible(eventPath, catchPath);
}


function evalAliasScopeKey(reference, name) {
    const scope = spawnNearestBindingScope(reference, name);
    return scope ? `${spawnScopeKey(scope)}:${name}` : "";
}

function evalAliasStateAtOffset(aliases, key, offset, reference) {
    if (!key || !reference) return false;

    const events = aliases.get(key) || [];
    const referencePath = evalAliasExecutionPath(reference);

    // Events are appended in offset order. The state is set by the last
    // visible event before `offset`, so search backwards from there instead
    // of replaying every earlier write to the same name.
    let low = 0;
    let high = events.length;

    while (low < high) {
        const mid = (low + high) >> 1;
        if (events[mid].offset < offset) low = mid + 1;
        else high = mid;
    }

    for (let i = low - 1; i >= 0; i--) {
        if (evalAliasEventVisible(events[i], reference, referencePath)) {
            return events[i].isAlias;
        }
    }

    return false;
}

function evalAliasStateAt(aliases, key, reference) {
    return reference
        ? evalAliasStateAtOffset(
            aliases, key, reference.startIndex, reference
        )
        : false;
}

function evalAliasValue(node, aliases) {
    let current = unwrapTypeOnly(node);

    while (current && current.type === "parenthesized_expression") {
        current = unwrapTypeOnly((named(current) || [])[0]);
    }

    if (!current) return false;

    if (current.type === "identifier") {
        const name = text(current);

        if (name === "eval") {
            return !isNameShadowed(current, "eval");
        }

        const key = evalAliasScopeKey(current, name);
        return evalAliasStateAt(aliases, key, current);
    }

    if (current.type === "member_expression") {
        return text(field(current, "property")) === "eval" &&
            isUnshadowedGlobalThis(current);
    }

    return false;
}

function evalAliasFunctionBinding(node) {
    let nameNode = null;
    let scope = null;

    if (
        node.type === "function_declaration" ||
        node.type === "generator_function_declaration"
    ) {
        nameNode = field(node, "name");

        if (!nameNode || nameNode.type !== "identifier") return null;

        scope = spawnNearestBindingScope(parentOf(node), text(nameNode));
    } else {
        const parent = parentOf(node);

        if (
            parent?.type === "variable_declarator" &&
            field(parent, "value")?.startIndex === node.startIndex
        ) {
            nameNode = field(parent, "name");
        } else if (
            parent?.type === "assignment_expression" &&
            field(parent, "right")?.startIndex === node.startIndex
        ) {
            nameNode = unwrapTypeOnly(field(parent, "left"));
        } else {
            return null;
        }

        if (!nameNode || nameNode.type !== "identifier") return null;

        scope = spawnNearestBindingScope(nameNode, text(nameNode));
    }

    if (!scope || !nameNode) return null;

    return {
        bindingKey: `${spawnScopeKey(scope)}:${text(nameNode)}`,
        functionKey: spawnScopeKey(node)
    };
}

function evalAliasEnclosingFunction(node) {
    let current = node;

    while (current) {
        if (FUNCTION_SCOPE_TYPES.has(current.type)) return current;
        current = parentOf(current);
    }

    return null;
}

function evalAliasScopeIsInsideFunction(scope, fn) {
    if (!scope || !fn) return false;

    return scope.startIndex >= fn.startIndex &&
        scope.endIndex <= fn.endIndex;
}

function isEvalAliasReference(reference, context, callNode) {
    if (!reference || reference.type !== "identifier") return false;

    const name = text(reference);
    const key = evalAliasScopeKey(reference, name);
    const bindingScope = spawnNearestBindingScope(reference, name);
    const enclosingFunction = evalAliasEnclosingFunction(callNode);

    if (
        bindingScope &&
        enclosingFunction &&
        !evalAliasScopeIsInsideFunction(bindingScope, enclosingFunction)
    ) {
        const functionKey = spawnScopeKey(enclosingFunction);
        const sites = context.invocationSites.get(functionKey) || [];

        if (sites.length) {
            return sites.some(
                site => evalAliasStateAt(context.aliases, key, site)
            );
        }

        return (context.aliases.get(key) || []).some(
            event => event.isAlias
        );
    }

    return evalAliasStateAt(context.aliases, key, reference);
}

function evalAliasAppendEvent(aliases, key, event) {
    let events = aliases.get(key);

    if (!events) {
        events = [];
        aliases.set(key, events);
    }

    // Tasks run in offset order, so events stay sorted by offset;
    // evalAliasStateAtOffset relies on that.
    events.push(event);
}

// Writes sorted by start offset, so each control statement only looks at the
// writes inside it instead of every write in the file.
function evalAliasWritesByStart(writes) {
    return writes
        .map((write, index) => ({ write, index, start: write.node.startIndex }))
        .sort((a, b) => a.start - b.start || a.index - b.index);
}

function evalAliasWritesWithin(node, writesByStart) {
    let low = 0;
    let high = writesByStart.length;

    while (low < high) {
        const mid = (low + high) >> 1;
        if (writesByStart[mid].start < node.startIndex) low = mid + 1;
        else high = mid;
    }

    const inside = [];
    for (let i = low; i < writesByStart.length && writesByStart[i].start <= node.endIndex; i++) {
        inside.push(writesByStart[i]);
    }

    return inside
        .sort((a, b) => a.index - b.index)
        .map(entry => entry.write);
}

function evalAliasControlKeys(task, writesByStart) {
    const node = task.node;

    return [...new Set(
        evalAliasWritesWithin(node, writesByStart)
            .filter(write =>
                write.node.startIndex >= node.startIndex &&
                write.node.endIndex <= node.endIndex &&
                evalAliasSameFunctionContext(write.node, node) &&
                (
                    task.kind !== "try-enter" ||
                    write.offset < task.offset
                )
            )
            .map(write => write.key)
    )];
}

function evalAliasControlResult(task, key, aliases) {
    const node = task.node;
    const incoming = evalAliasStateAtOffset(
        aliases, key, node.startIndex, node
    );

    if (task.kind === "if") {
        const parts = evalAliasIfParts(node);

        const conditionState = parts.condition
            ? evalAliasStateAtOffset(
                aliases,
                key,
                parts.condition.endIndex + 1,
                parts.condition
            )
            : incoming;

        const thenState = parts.consequence
            ? evalAliasStateAtOffset(
                aliases, key, parts.consequence.endIndex, parts.consequence
            )
            : conditionState;

        const elseState = parts.alternative
            ? evalAliasStateAtOffset(
                aliases, key, parts.alternative.endIndex, parts.alternative
            )
            : conditionState;

        return thenState || elseState;
    }

    if (task.kind === "loop") {
        const body = evalAliasLoopBody(node);
        const condition = evalAliasLoopCondition(node);

        const conditionState = condition
            ? evalAliasStateAtOffset(
                aliases, key, condition.endIndex + 1, condition
            )
            : incoming;

        const bodyState = body
            ? evalAliasStateAtOffset(aliases, key, body.endIndex, body)
            : incoming;

        if (node.type === "do_statement") return bodyState;

        // A while/for loop may execute zero times.
        return conditionState || bodyState;
    }

    if (task.kind === "switch") {
        const body = (named(node) || []).find(
            child => child.type === "switch_body"
        );

        if (!body) return incoming;

        const children = named(node) || [];
        const discriminant = children.find(child => !evalAliasSameNode(child, body));
        const baseline = discriminant
            ? evalAliasStateAtOffset(
                aliases, key, discriminant.endIndex + 1, discriminant
            )
            : incoming;

        const branches = (named(body) || []).filter(
            child =>
                child.type === "switch_case" ||
                child.type === "switch_default"
        );

        if (!branches.length) return baseline;

        const hasDefault = branches.some(
            child => child.type === "switch_default"
        );

        const possibleStates = branches.map(
            branch => evalAliasStateAtOffset(
                aliases, key, branch.endIndex, branch
            )
        );

        if (!hasDefault) possibleStates.push(baseline);

        return possibleStates.some(Boolean);
    }

    if (
        task.kind === "try-join" ||
        task.kind === "try-enter"
    ) {
        const parts = evalAliasTryParts(node);
        const tryState = parts.body
            ? evalAliasStateAtOffset(
                aliases, key, parts.body.endIndex, parts.body
            )
            : incoming;

        const catchState = parts.catcher
            ? evalAliasStateAtOffset(
                aliases, key, parts.catcher.endIndex, parts.catcher
            )
            : false;

        return parts.catcher ? tryState || catchState : tryState;
    }

    if (task.kind === "try-exit") {
        const parts = evalAliasTryParts(node);

        return parts.finalizer
            ? evalAliasStateAtOffset(
                aliases,
                key,
                parts.finalizer.endIndex,
                parts.finalizer
            )
            : incoming;
    }

    return incoming;
}

function evalAliasBindingsOf(root) {
    const writes = [];
    const controls = [];

    walkRuntime(root, node => {
        let target = null;
        let value = null;
        const offset = node.endIndex;

        if (node.type === "variable_declarator") {
            target = unwrapTypeOnly(field(node, "name"));
            value = field(node, "value");

            if (!value) return;
        } else if (node.type === "assignment_expression") {
            target = unwrapTypeOnly(field(node, "left"));
            const right = field(node, "right");

            if (!right) return;

            const leftEnd = target
                ? target.endIndex - node.startIndex
                : -1;
            const rightStart = right.startIndex - node.startIndex;
            const operator = target
                ? text(node).slice(leftEnd, rightStart).trim()
                : "";

            value = operator === "=" ? right : null;
        } else if (node.type === "update_expression") {
            target = (named(node) || []).find(
                child => child.type === "identifier"
            ) || null;

            value = null;
        } else {
            return;
        }

        if (!target || target.type !== "identifier") return;

        const name = text(target);
        const scope = spawnNearestBindingScope(target, name);
        if (!scope) return;

        writes.push({
            key: `${spawnScopeKey(scope)}:${name}`,
            value,
            offset,
            start: node.startIndex,
            node,
            contextPath: evalAliasExecutionPath(node)
        });
    });

    walkRuntime(root, node => {
        if (node.type === "if_statement") {
            controls.push({
                kind: "if", node, offset: node.endIndex
            });
        } else if (EVAL_ALIAS_LOOP_TYPES.has(node.type)) {
            controls.push({
                kind: "loop", node, offset: node.endIndex
            });
        } else if (node.type === "switch_statement") {
            controls.push({
                kind: "switch", node, offset: node.endIndex
            });
        } else if (node.type === "try_statement") {
            const parts = evalAliasTryParts(node);

            if (parts.finalizer) {
                controls.push({
                    kind: "try-enter",
                    node,
                    offset: parts.finalizer.startIndex
                });
                controls.push({
                    kind: "try-exit",
                    node,
                    offset: node.endIndex
                });
            } else {
                controls.push({
                    kind: "try-join",
                    node,
                    offset: node.endIndex
                });
            }
        }
    });

    const tasks = [
        ...writes.map(write => ({
            kind: "write",
            node: write.node,
            offset: write.offset,
            start: write.start,
            write
        })),
        ...controls
    ];

    tasks.sort((a, b) =>
        a.offset - b.offset ||
        (a.kind === "write" ? -1 : b.kind === "write" ? 1 : 0) ||
        ((a.node.endIndex - a.node.startIndex) -
         (b.node.endIndex - b.node.startIndex))
    );

    const aliases = new Map();
    const writesByStart = evalAliasWritesByStart(writes);

    for (const task of tasks) {
        if (task.kind === "write") {
            const write = task.write;
            const isAlias = write.value
                ? evalAliasValue(write.value, aliases)
                : false;

            evalAliasAppendEvent(aliases, write.key, {
                offset: write.offset,
                isAlias,
                contextPath: write.contextPath,
                node: write.node
            });

            continue;
        }

        const contextPath = evalAliasExecutionPath(task.node);

        for (const key of evalAliasControlKeys(task, writesByStart)) {
            const isAlias = evalAliasControlResult(task, key, aliases);

            evalAliasAppendEvent(aliases, key, {
                offset: task.offset,
                isAlias,
                contextPath,
                node: task.node
            });
        }
    }

    const functionsByBinding = new Map();

    walkRuntime(root, node => {
        if (!FUNCTION_SCOPE_TYPES.has(node.type)) return;

        const info = evalAliasFunctionBinding(node);
        if (!info) return;

        const entries = functionsByBinding.get(info.bindingKey) || [];

        if (!entries.includes(info.functionKey)) {
            entries.push(info.functionKey);
        }

        functionsByBinding.set(info.bindingKey, entries);
    });

    const invocationSites = new Map();

    walkRuntime(root, node => {
        if (node.type !== "call_expression") return;

        const callee = unwrapTypeOnly(
            field(node, "function") || (named(node) || [])[0]
        );

        if (callee?.type !== "identifier") return;

        const bindingKey = evalAliasScopeKey(callee, text(callee));
        const functionKeys = functionsByBinding.get(bindingKey) || [];

        for (const functionKey of functionKeys) {
            const sites = invocationSites.get(functionKey) || [];
            sites.push(node);
            invocationSites.set(functionKey, sites);
        }
    });

    return { aliases, invocationSites };
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

function emptyFacts() {
    return {
        ast: false,
        routes: [],
        exports: [],
        imports: [],
        env: [],
        calls: { network: [], filesystem: [], process: [], crypto: [], dynamic: [] },
        operations: {
            inboundHttp: false,
            outboundHttp: false,
            outboundNetwork: false,
            diskRead: false,
            diskWrite: false,
            diskDelete: false,
            dynamicEval: false,
            processSpawn: false,
            childProcess: false,
            processExit: false,
            cryptoUse: false,
            secretComparison: false,
            unsafeDeserialization: false,
            nativeCode: false,
            dynamicImport: false,
            dynamicReference: false,
            suspiciousText: false,
            envDump: false,
            envExfiltration: false,
            browserStorageDump: false,
            browserExfiltration: false,
            credentialRead: false,
            credentialExfiltration: false,
            dnsExfiltration: false
        },
        dangerous: [],
        riskSignals: []
    };
}

// tree-sitter recovers from broken syntax by inserting ERROR nodes, and the
// node itself is the only reliable place to ask.
function hasParseError(ast) {
    if (ast.metrics?.hasError) return true;
    const root = ast.root;
    if (typeof root.hasError === "function") return Boolean(root.hasError());
    return Boolean(root.hasError);
}

function extract(content, language = "javascript") {
    const ast = TreeParser.parse(String(content || ""), language);
    try {
        return extractFrom(ast);
    } finally {
        TreeParser.release(ast);
    }
}

function extractFrom(ast) {
    const outer = [bindingCache, parentCache, pathCache, declCache, resolvedCache];
    bindingCache = new Map();
    parentCache = new Map();
    pathCache = new Map();
    declCache = null;
    resolvedCache = null;
    plainCache = null;
    constCache = null;
    try {
        return extractFromTree(ast);
    } finally {
        [bindingCache, parentCache, pathCache, declCache, resolvedCache] = outer;
    }
}

function extractFromTree(ast) {
    const facts = emptyFacts();

    // A partial parse would report proven absences that are really parser gaps,
    // so anything with an ERROR node is handed back to the text fallback.
    if (!ast.ok || !ast.root || hasParseError(ast)) {
        facts.error = ast.error || "source did not parse cleanly";
        if (ast.parseError) facts.parseError = ast.parseError;
        return facts;
    }

    facts.ast = true;

    const spawnBindings = spawnBindingsOf(ast.root);
    const fsBindings = spawnBindingsOf(ast.root, FS_BINDING_SPEC);
    const netBindings = spawnBindingsOf(ast.root, NET_BINDING_SPEC);
    const nativeBindings = nativeBindingsOf(ast.root);
    const envReads = {};
    const evalAliases = evalAliasBindingsOf(ast.root);
    const routes = new Set();
    const exportsFound = new Set();
    const imports = new Set();
    const env = new Set();
    const calls = { network: new Set(), filesystem: new Set(), process: new Set(), crypto: new Set(), dynamic: new Set() };
    const signals = [];

    const signal = (name, evidence, node) => {
        signals.push({ signal: name, evidence, line: line(node) });
    };

    walkRuntime(ast.root, node => {
        switch (node.type) {
            case "call_expression":
                visitCall(node, { facts, routes, imports, calls, signal, spawnBindings, fsBindings, netBindings, evalAliases, nativeBindings });
                visitEnvSink(node, field(node, "function"), field(node, "arguments"), { facts, signal, netBindings, nativeBindings, envReads });
                visitScriptAttribute(node, { facts, calls, signal });
                break;
            case "new_expression": {
                visitEnvSink(node, field(node, "constructor"), field(node, "arguments"), { facts, signal, netBindings, nativeBindings, envReads });
                const constructor = field(node, "constructor");
                // Browser requests: new XMLHttpRequest(), new WebSocket(url), new window.EventSource(url)
                const request = browserRequestName(constructor);
                if (request) {
                    facts.operations.outboundHttp = true;
                    calls.network.add(request);
                    signal("outbound_http", request, node);
                }
                // new net.Socket(), new tls.TLSSocket(s), new WebSocket(url) from "ws"
                const socket = netConstructorName(constructor, netBindings);
                if (socket) {
                    facts.operations.outboundHttp = true;
                    calls.network.add(socket);
                    signal("outbound_http", socket, node);
                }
                if (constructor && isFunctionConstructorRef(constructor)) {
                    facts.operations.dynamicEval = true;
                    calls.dynamic.add(`new ${codeText(constructor)}`);
                    signal("dynamic_code", `new ${codeText(constructor)}`, node);
                }
                if (constructor?.type === "member_expression") {
                    // new ffi.Library("libc", {...})
                    const object = exprText(field(constructor, "object")).split("\n")[0];
                    const nativeEvidence = nativeCallEvidence({
                        object, property: text(field(constructor, "property")), callee: constructor, host: rootObjectOf(object)
                    }, nativeBindings);
                    if (nativeEvidence) markNative(facts, calls, signal, nativeEvidence, node);
                }
                const constructorObject = constructor && field(constructor, "object");
                const constructorProperty = constructor && field(constructor, "property");
                const constructorIndex = constructor && field(constructor, "index");

                const directFunction =
                    constructor?.type === "identifier" &&
                    text(constructor) === "Function" &&
                    !isNameShadowed(constructor, "Function");

                const globalFunction =
                    constructor?.type === "member_expression" &&
                    text(constructorObject) === "globalThis" &&
                    isUnshadowedGlobalThis(constructor) &&
                    text(constructorProperty) === "Function";

                const computedGlobalFunction =
                    constructor?.type === "subscript_expression" &&
                    text(constructorObject) === "globalThis" &&
                    isUnshadowedGlobalThis(constructor) &&
                    stringLiteral(constructorIndex) === "Function";

                if (directFunction || globalFunction || computedGlobalFunction) {
                    const evidence = "new " + codeText(constructor);
                    facts.operations.dynamicEval = true;
                    calls.dynamic.add(evidence);
                    signal("dynamic_code", evidence, node);
                }
                break;
            }
            case "member_expression":
                visitMember(node, { facts, env, signal });
                visitNativeReference(node, { facts, calls, signal, nativeBindings });
                break;
            case "subscript_expression":
                visitSubscript(node, { env, signal });
                break;
            case "assignment_expression":
                visitAssignment(node, { exportsFound });
                visitBrowserAssignment(node, { facts, calls, signal, nativeBindings, envReads });
                break;
            case "export_statement":
                visitExport(node, { exportsFound });
                break;
            case "import_statement": {
                if (isTypeOnlyImport(node)) break;
                const requireClause = importRequireClauseOf(node);
                const source = stringLiteral(field(requireClause || node, "source"));
                if (source) {
                    imports.add(source);
                    visitModuleSource(source, requireClause ? "require" : "import", node, { facts, calls, signal });
                }
                break;
            }
            case "binary_expression":
                visitComparison(node, { facts, signal });
                break;
            default:
                break;
        }
    });

    facts.routes = [...routes];
    facts.exports = [...exportsFound].sort();
    facts.imports = [...imports].sort();
    facts.env = [...env].sort();
    facts.calls = {
        network: [...calls.network].sort(),
        filesystem: [...calls.filesystem].sort(),
        process: [...calls.process].sort(),
        crypto: [...calls.crypto].sort(),
        dynamic: [...calls.dynamic].sort()
    };
    markEnvExfiltration(facts.operations, signals);
    facts.dangerous = dangerousOf(facts.operations);
    facts.riskSignals = signals;

    return facts;
}

// Local names that resolve to a process-spawning module, collected before the
// main walk so a call is judged by what its callee is, not by its spelling:
//   const cp = require("child_process")     -> modules: cp
//   const { exec: sh } = require("child_process") -> functions: sh
//   import { spawn } from "node:child_process"    -> functions: spawn
function spawnRootIdentifierNode(node) {
    let current = unwrapTypeOnly(node);
    while (current &&
        (current.type === "member_expression" ||
         current.type === "subscript_expression")) {
        current = unwrapTypeOnly(field(current, "object"));
    }
    return current?.type === "identifier" ? current : null;
}

function spawnScopeKey(scope) {
    if (!scope) return "";
    return `${scope.type}:${scope.startIndex}:${scope.endIndex}`;
}

function spawnScopeDeclaresBinding(scope, name) {
    if (FUNCTION_SCOPE_TYPES.has(scope.type)) {
        return functionScopeHasBinding(scope, name);
    }

    if (scope.type === "program") {
        return lexicalScopeHasBinding(scope, name) ||
            varScopeHasBinding(scope, name);
    }

    if (LEXICAL_SCOPE_TYPES.has(scope.type)) {
        return lexicalScopeHasBinding(scope, name);
    }

    return false;
}

function spawnNearestBindingScope(reference, name) {
    let current = reference;

    while (current) {
        if (
            (FUNCTION_SCOPE_TYPES.has(current.type) ||
             LEXICAL_SCOPE_TYPES.has(current.type) ||
             current.type === "program") &&
            spawnScopeDeclaresBinding(current, name)
        ) {
            return current;
        }

        current = parentOf(current);
    }

    return null;
}

function spawnResolvesBinding(reference, name, kind, bindings) {
    const scope = spawnNearestBindingScope(reference, name);
    if (!scope) return false;

    const scoped = kind === "modules"
        ? bindings.moduleScopes
        : bindings.functionScopes;

    return Boolean(scoped.get(spawnScopeKey(scope))?.has(name));
}

// Also used for fs (FS_BINDING_SPEC); `origins` maps a bound function to the
// module export it came from, so `const { unlinkSync: del } = ...` reads as unlinkSync.
function spawnBindingsOf(root, spec = SPAWN_BINDING_SPEC) {
    const modules = new Set();
    const functions = new Set();
    const moduleScopes = new Map();
    const functionScopes = new Map();
    const origins = new Map();
    // No module of the family is named anywhere in the file: nothing to bind.
    const source = text(root);
    if (![...spec.modules].some(name => source.includes(name))) {
        return { modules, functions, moduleScopes, functionScopes, origins };
    }
    const setOrigin = (scope, name, origin) => {
        if (scope && name && origin) origins.set(`${spawnScopeKey(scope)}|${name}`, origin);
    };
    const bindModule = (scope, name) => {
        modules.add(name);
        return addScoped(moduleScopes, scope, name);
    };
    const bindFunction = (scope, name, origin) => {
        if (spec.submodules.has(origin)) return bindModule(scope, name);
        functions.add(name);
        setOrigin(scope, name, origin);
        return addScoped(functionScopes, scope, name);
    };

    const addScoped = (map, scope, name) => {
        if (!scope || !name) return false;

        let names = map.get(spawnScopeKey(scope));
        if (!names) {
            names = new Set();
            map.set(spawnScopeKey(scope), names);
        }

        const existed = names.has(name);
        names.add(name);
        return !existed;
    };

    function declarationScopeOf(declarator) {
        const isVar = parentOf(declarator)?.type === "variable_declaration";
        let current = parentOf(parentOf(declarator));

        while (current) {
            if (current.type === "program") return current;

            if (isVar
                ? FUNCTION_SCOPE_TYPES.has(current.type)
                : LEXICAL_SCOPE_TYPES.has(current.type)) {
                return current;
            }

            current = parentOf(current);
        }

        return root;
    }

    function importScopeOf(node) {
        let current = parentOf(node);

        while (current) {
            if (current.type === "program") return current;
            if (LEXICAL_SCOPE_TYPES.has(current.type)) return current;
            current = parentOf(current);
        }

        return root;
    }

    const bindNames = (target, source, scope) => {
        if (!target || !spec.modules.has(source)) return;

        if (target.type === "identifier") {
            bindModule(scope, text(target));
            return;
        }

        walk(target, node => {
            if (node.type === "shorthand_property_identifier_pattern") {
                const name = text(node);
                bindFunction(scope, name, name);
            }

            if (node.type === "pair_pattern") {
                const children = named(node) || [];
                const value = children[children.length - 1];
                const key = field(node, "key") || children[0];
                const origin = key?.type === "string" ? stringLiteral(key) : key ? text(key) : null;

                if (value?.type === "identifier") {
                    bindFunction(scope, text(value), origin);
                }
            }
        });
    };

    // `require("fs").promises` / `(await import("fs")).promises`
    const inlineSubmodule = (value) => value?.type === "member_expression" &&
        spec.submodules.has(text(field(value, "property"))) &&
        spec.modules.has(inlineModuleSource(field(value, "object")));

    // import("fs").then(m => ...) / .then(({ rmSync }) => ...) / .then(function (m) {...})
    const bindCallbackParam = (node) => {
        const callee = unwrapTypeOnly(field(node, "function"));
        if (callee?.type !== "member_expression" ||
            !MODULE_CALLBACKS.has(text(field(callee, "property")))) return;
        const source = inlineModuleSource(field(callee, "object"));
        if (!spec.modules.has(source)) return;
        const fn = unwrapTypeOnly(args(node)[0]);
        if (fn?.type !== "arrow_function" && fn?.type !== "function_expression") return;
        let param = field(fn, "parameter") ||
            ((named(field(fn, "parameters")) || []).filter(c => c.type !== "comment")[0]);
        if (param?.type === "required_parameter" || param?.type === "optional_parameter") {
            param = field(param, "pattern") || (named(param) || [])[0];
        }
        if (param?.type === "identifier" || param?.type === "object_pattern") {
            bindNames(param, source, fn);
        }
    };

    // First pass: preserve existing require/import/destructuring support.
    walk(root, node => {
        if (node.type === "call_expression") {
            bindCallbackParam(node);
            return;
        }

        if (node.type === "variable_declarator") {
            let value = unwrapTypeOnly(field(node, "value"));

            if (value?.type === "await_expression") {
                value = unwrapTypeOnly(field(value, "argument") ||
                    (named(value) || [])[0]);
            }

            if (value?.type === "call_expression") {
                const { object, property } = callTarget(value);

                if (isImporter(object, property)) {
                    bindNames(
                        field(node, "name"),
                        stringLiteral(args(value)[0]),
                        declarationScopeOf(node)
                    );
                }
            } else if (inlineSubmodule(value) && field(node, "name")?.type === "identifier") {
                bindModule(declarationScopeOf(node), text(field(node, "name")));
            }

            return;
        }

        if (node.type === "import_statement") {
            if (isTypeOnlyImport(node)) return;

            const requireClause = importRequireClauseOf(node);
            const source = stringLiteral(field(requireClause || node, "source"));
            if (!source || !spec.modules.has(source)) return;

            const scope = importScopeOf(node);

            if (requireClause) {
                const local = (named(requireClause) || []).find(child => child.type === "identifier");
                if (local) bindModule(scope, text(local));
                return;
            }

            walk(node, child => {
                if (child.type === "import_specifier") {
                    if (isTypeOnlySpecifier(child)) return;
                    const imported = field(child, "name");
                    const local = field(child, "alias") || imported;

                    if (local) {
                        const origin = imported?.type === "string" ? stringLiteral(imported) : text(imported);
                        bindFunction(scope, text(local), origin);
                    }
                } else if (
                    child.type === "namespace_import" ||
                    child.type === "import_clause"
                ) {
                    const local = field(child, "name") ||
                        (named(child) || [])[0];

                    if (local?.type === "identifier") bindModule(scope, text(local));
                }
            });
        }
    });

    const declarators = [];
    walk(root, node => {
        if (node.type === "variable_declarator") {
            declarators.push(node);
        }
    });

    // Repeated passes support simple chains such as run2 = run.
    let changed = true;
    let pass = 0;

    while (changed && pass <= declarators.length) {
        changed = false;
        pass++;

        for (const node of declarators) {
            const target = field(node, "name");
            if (target?.type !== "identifier") continue;

            let value = unwrapTypeOnly(field(node, "value"));

            if (value?.type === "await_expression") {
                value = unwrapTypeOnly(field(value, "argument") ||
                    (named(value) || [])[0]);
            }

            if (!value) continue;

            const name = text(target);
            const scope = declarationScopeOf(node);

            if (value.type === "call_expression" && spec.factories.size) {
                // const api = axios.create(...) / got.extend(...)
                const fnNode = unwrapTypeOnly(field(value, "function"));
                if (fnNode?.type === "member_expression" &&
                    spec.factories.has(text(field(fnNode, "property")))) {
                    const recv = unwrapTypeOnly(field(fnNode, "object"));
                    const bound = recv?.type === "identifier"
                        ? spawnResolvesBinding(recv, text(recv), "modules", { moduleScopes, functionScopes })
                        : spec.modules.has(inlineModuleSource(recv));
                    if (bound && bindModule(scope, name)) changed = true;
                }
            } else if (
                value.type === "member_expression" ||
                value.type === "subscript_expression"
            ) {
                const receiver = spawnRootIdentifierNode(
                    field(value, "object")
                );

                const propertyNode = value.type === "member_expression"
                    ? field(value, "property")
                    : field(value, "index");

                const property = propertyNode?.type === "string"
                    ? stringLiteral(propertyNode)
                    : propertyNode?.type === "template_string"
                        ? stringLiteral(propertyNode)
                        : propertyNode ? text(propertyNode) : null;

                const fromModule = receiver &&
                    spawnResolvesBinding(
                        receiver, text(receiver), "modules",
                        { moduleScopes, functionScopes }
                    );
                const fromInline = !receiver && value.type === "member_expression" &&
                    spec.modules.has(inlineModuleSource(field(value, "object")));
                if (fromInline && spec.functions.has(property)) {
                    if (bindFunction(scope, name, property)) changed = true;
                } else if (fromModule && spec.submodules.has(property) && value.type === "member_expression" &&
                    receiver === unwrapTypeOnly(field(value, "object"))) {
                    if (bindModule(scope, name)) changed = true;
                } else if (fromModule && spec.functions.has(property)) {
                    if (bindFunction(scope, name, property)) changed = true;
                }
            } else if (value.type === "identifier") {
                const sourceName = text(value);
                const bindings = { moduleScopes, functionScopes };

                if (spawnResolvesBinding(
                    value, sourceName, "modules", bindings
                )) {
                    if (bindModule(scope, name)) changed = true;
                } else if (spawnResolvesBinding(
                    value, sourceName, "functions", bindings
                )) {
                    const from = spawnNearestBindingScope(value, sourceName);
                    if (bindFunction(scope, name, origins.get(`${spawnScopeKey(from)}|${sourceName}`))) changed = true;
                }
            }
        }
    }

    return { modules, functions, moduleScopes, functionScopes, origins };
}

// The module a `require("m")` / `import("m")` / `(await import("m"))` expression loads.
function inlineModuleSource(node) {
    let base = unwrapTypeOnly(node);
    for (let i = 0; i < 8 && base; i++) {
        if (base.type === "parenthesized_expression") base = unwrapTypeOnly((named(base) || [])[0]);
        else if (base.type === "await_expression") base = unwrapTypeOnly(field(base, "argument") || (named(base) || [])[0]);
        else break;
    }
    if (base?.type !== "call_expression") return null;
    const { object, property } = callTarget(base);
    if (!isImporter(object, property)) return null;
    return stringLiteral(args(base)[0]);
}

// The fs method a call reaches, or null: fs.x(), fsp.x(), a bound fs module
// (files.x(), require("fs").x(), w.x() with w = require("fs").promises) or a
// bound fs function (writeFileSync(), del() from { unlinkSync: del }).
function fsMethodOf(callee, { object, property }, host, fsBindings) {
    if (object) {
        if (host === "fs" || host === "fsp" || host === "fileSystem") return property;
        let base = unwrapTypeOnly(field(callee, "object"));
        while (base?.type === "member_expression") base = unwrapTypeOnly(field(base, "object"));
        if (base?.type === "identifier") {
            return spawnResolvesBinding(base, text(base), "modules", fsBindings) ? property : null;
        }
        return FS_MODULES.has(inlineModuleSource(base)) && !MODULE_CALLBACKS.has(property) ? property : null;
    }
    if (callee?.type !== "identifier" || !spawnResolvesBinding(callee, property, "functions", fsBindings)) return null;
    const scope = spawnNearestBindingScope(callee, property);
    return fsBindings.origins.get(`${spawnScopeKey(scope)}|${property}`) || null;
}

// The network function a call reaches through a bound HTTP module, or null.
// Classes that open a connection; new https.Agent() or new http.Server() do not.
const NET_CONNECT_CLASSES = new Set(["Socket", "TLSSocket", "WebSocket", "ClientRequest", "Client", "SMTPConnection"]);
function netConstructorName(constructor, netBindings) {
    const ctor = unwrapTypeOnly(constructor);
    if (!ctor) return null;
    let base = ctor;
    while (base?.type === "member_expression") base = unwrapTypeOnly(field(base, "object"));
    let bound;
    if (base === ctor) {
        // new (require("ws"))(url)
        if (ctor.type !== "identifier") return NET_MODULES.has(inlineModuleSource(ctor)) ? `new ${codeText(ctor)}` : null;
        const name = text(ctor);
        // new WebSocket(url) with WebSocket = require("ws"): the module is the class.
        if (spawnResolvesBinding(ctor, name, "modules", netBindings)) bound = true;
        else if (spawnResolvesBinding(ctor, name, "functions", netBindings)) {
            const scope = spawnNearestBindingScope(ctor, name);
            bound = NET_CONNECT_CLASSES.has(netBindings.origins.get(`${spawnScopeKey(scope)}|${name}`));
        }
    } else {
        if (!NET_CONNECT_CLASSES.has(text(field(ctor, "property")))) return null;
        bound = base?.type === "identifier"
            ? spawnResolvesBinding(base, text(base), "modules", netBindings)
            : NET_MODULES.has(inlineModuleSource(base));
    }
    return bound ? `new ${codeText(ctor)}` : null;
}

function netMethodOf(callee, { object, property }, netBindings) {
    if (object) {
        const receiver = unwrapTypeOnly(field(callee, "object"));
        const paginate = NET_PAGINATE.has(property) && receiver?.type === "member_expression" &&
            text(field(receiver, "property")) === "paginate";
        if (!NET_FUNCTIONS.has(property) && !paginate) return null;
        let base = receiver;
        while (base?.type === "member_expression") base = unwrapTypeOnly(field(base, "object"));
        if (base?.type === "identifier") {
            return spawnResolvesBinding(base, text(base), "modules", netBindings) ? property : null;
        }
        return NET_MODULES.has(inlineModuleSource(base)) ? property : null;
    }
    if (callee?.type === "identifier") {
        // got(u), nodeFetch(u): the module itself is the client
        if (spawnResolvesBinding(callee, property, "modules", netBindings)) return property;
        // { request } from "undici" yes; { isAxiosError } from "axios" no
        if (!spawnResolvesBinding(callee, property, "functions", netBindings)) return null;
        // { resolve as r } from "dns": the method is the export, not the local name
        const scope = spawnNearestBindingScope(callee, property);
        const origin = netBindings.origins.get(`${spawnScopeKey(scope)}|${property}`);
        return NET_FUNCTIONS.has(origin) ? origin : null;
    }
    // require("got")(u)
    return NET_MODULES.has(inlineModuleSource(callee)) ? "call" : null;
}

function isSpawnCall({ object, property, raw, callee }, host, spawnBindings) {
    if (!property) return false;

    const receiver = object ? field(callee, "object") : null;
    const root = spawnRootIdentifierNode(receiver);
    const rootName = root ? text(root) : null;

    // A recognized module alias remains a spawning capability.
    if (object && root && spawnResolvesBinding(
        root, rootName, "modules", spawnBindings
    )) {
        return true;
    }

    // A known function alias must resolve to the trusted binding in scope.
    if (!object && spawnResolvesBinding(
        callee, property, "functions", spawnBindings
    )) {
        return true;
    }

    if (!SPAWN_FUNCTIONS.has(property)) return false;

    if (object) {
        // Preserve the existing inline require("child_process") case.
        if (/child_process/.test(raw)) return true;

        // A locally declared receiver shadows the conventional module name.
        if (root && spawnNearestBindingScope(root, rootName)) return false;

        return !SPAWN_ONLY_WHEN_BOUND.has(property) &&
            /^(child_?process|cp)$/i.test(host);
    }

    return !SPAWN_ONLY_WHEN_BOUND.has(property);
}
// What loading a module named in the source means: child_process and vm are
// code execution, a URL or data: module is code the file does not contain.
function visitModuleSource(source, how, node, { facts, calls, signal }) {
    if (CHILD_PROCESS_MODULES.has(source)) {
        const evidence = `${how}(child_process)`;
        facts.operations.childProcess = true;
        calls.process.add(evidence);
        signal("child_process_import", evidence, node);
    }
    if (VM_MODULES.has(source)) {
        const evidence = `${how}(vm)`;
        facts.operations.dynamicEval = true;
        calls.dynamic.add(evidence);
        signal("dynamic_code", evidence, node);
    }
    if (REMOTE_SPECIFIER.test(source)) {
        const evidence = `${how}(${source})`;
        facts.operations.dynamicImport = true;
        calls.dynamic.add(evidence);
        signal("dynamic_import", evidence, node);
    }
    if (isNativeAddonPath(source)) {
        markNative(facts, calls, signal, `${how}(*.node)`, node);
    }
}

const DECL_SEARCH_NODES = 500000;
// Memoized per name and kind, so a name assigned in thousands of places is resolved once.
function resolvedThrough(identifier, kind, resolveValue) {
    resolvedCache ??= new Map();
    const key = `${kind}:${text(identifier)}`;
    if (resolvedCache.has(key)) return resolvedCache.get(key);
    resolvedCache.set(key, null);
    let result = null;
    for (const value of assignedValues(identifier)) {
        result = resolveValue(value);
        if (result) break;
    }
    resolvedCache.set(key, result);
    return result;
}

function assignedValues(identifier) {
    if (!declCache) {
        declCache = new Map();
        const root = rootOf(identifier);
        // descendantsOfType searches inside the parser, far cheaper than walking every node here.
        const nodes = typeof root.descendantsOfType === "function"
            ? root.descendantsOfType(["variable_declarator", "assignment_expression"]).slice(0, DECL_SEARCH_NODES) : [];
        for (const current of nodes) {
            const declarator = current.type === "variable_declarator";
            if (!declarator && text(current.children?.[1]) !== "=") continue;
            const left = unwrapTypeOnly(field(current, declarator ? "name" : "left"));
            const right = field(current, declarator ? "value" : "right");
            if (left?.type === "identifier" && right) {
                const name = text(left);
                if (!declCache.has(name)) declCache.set(name, []);
                declCache.get(name).push(right);
            }
        }
    }
    return declCache.get(text(identifier)) || [];
}

const FUNCTION_LITERALS = new Set(["arrow_function", "function_expression", "function", "generator_function", "generator_function_expression"]);

// The Function constructor reached without naming it: (() => {}).constructor,
// (async function () {}).constructor, Object.getPrototypeOf(function* () {}).constructor, or a name bound to one.
function isFunctionConstructorRef(node, depth = 0) {
    const current = unwrapExpression(node);
    if (!current || depth > 40) return false;
    if (current.type === "identifier") {
        return Boolean(resolvedThrough(current, "ctor", value => isFunctionConstructorRef(value, depth + 10)));
    }
    const property = current.type === "member_expression" ? text(field(current, "property"))
        : current.type === "subscript_expression" ? constantString(field(current, "index")) : null;
    if (property !== "constructor") return false;
    let object = unwrapExpression(field(current, "object"));
    if (object?.type === "call_expression" && text(field(object, "function")).replace(/\s+/g, "") === "Object.getPrototypeOf") {
        object = unwrapExpression(args(object)[0]);
    }
    return FUNCTION_LITERALS.has(object?.type) || isBuiltinFunction(object);
}

// Function.constructor, Math.max.constructor, [].map.constructor, "".at.constructor and
// Function.prototype.constructor are all Function. A class or an object is not listed.
const BUILTIN_FUNCTIONS = new Set([
    "Function", "Object", "Array", "String", "Number", "Boolean", "Symbol", "BigInt", "RegExp", "Date",
    "Promise", "Error", "Map", "Set", "WeakMap", "WeakSet", "Proxy", "eval", "require", "setTimeout",
    "setInterval", "setImmediate", "queueMicrotask", "parseInt", "parseFloat", "isNaN", "isFinite",
    "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI", "escape", "unescape", "atob", "btoa",
    "fetch", "structuredClone", "alert", "Buffer"
]);
// Namespaces whose plain members are functions: Math.max, JSON.parse, Object.keys.
const BUILTIN_NAMESPACES = new Set(["Math", "JSON", "Reflect", "Atomics", "Intl", "console", "Object", "Array", "String", "Number", "Promise", "Date", "Symbol", "Buffer"]);
const GLOBAL_OBJECTS = new Set(["globalThis", "global", "window", "self"]);
const NOT_METHODS = new Set(["prototype", "length", "name", "caller", "arguments"]);
function isBuiltinFunction(node) {
    if (!node) return false;
    if (node.type === "identifier") return BUILTIN_FUNCTIONS.has(text(node)) && !isNameShadowed(node, text(node));
    const chain = [];
    let base = node;
    while (base && (base.type === "member_expression" || base.type === "subscript_expression")) {
        const name = base.type === "member_expression" ? text(field(base, "property")) : constantString(field(base, "index"));
        if (name === null || name === undefined) return false;
        chain.unshift(name);
        base = unwrapExpression(field(base, "object"));
    }
    if (!base || !chain.length) return false;
    const [first, second] = chain;
    // [].map, "".at, /x/.test
    if (["array", "string", "template_string", "regex"].includes(base.type)) return chain.length === 1 && !NOT_METHODS.has(first);
    if (base.type !== "identifier" || isNameShadowed(base, text(base))) return false;
    const root = text(base);
    // globalThis.eval, window.Function
    if (GLOBAL_OBJECTS.has(root)) return chain.length === 1 && BUILTIN_FUNCTIONS.has(first);
    if (!BUILTIN_FUNCTIONS.has(root) && !BUILTIN_NAMESPACES.has(root)) return false;
    // Function.prototype is a function; String.prototype is not.
    if (chain.length === 1 && first === "prototype") return root === "Function";
    // Math.max, Intl.DateTimeFormat.supportedLocalesOf, String.prototype.at;
    // not Math.PI, Number.MAX_SAFE_INTEGER, Symbol.iterator or String.prototype.length.
    const last = chain[chain.length - 1];
    if (NOT_METHODS.has(last) || /^[A-Z0-9_]+$/.test(last)) return false;
    if (root === "Symbol" && chain.length === 1 && first !== "for" && first !== "keyFor") return false;
    return chain.slice(0, -1).every(name => name === "prototype" || /^[A-Z]/.test(name));
}

function isGlobalHost(node) {
    if (node?.type !== "identifier") return false;
    const name = text(node);
    if (!GLOBAL_HOSTS.has(name)) return false;
    return !isNameShadowed(node, name);
}

// The subscript in a callee chain whose name is hidden: an encoded or split
// index on any object, or any computed index on global / globalThis / window /
// self / process / module.
function hiddenCallee(callee, depth = 0) {
    let node = callee;
    // f.charCodeAt() on f = obj[name] uses a value; only a name called itself
    // (f(), f.call(), f.apply(), f.bind()) is resolved through its assignments.
    let calledItself = true;
    while (node && depth++ < 50) {
        if (node.type === "parenthesized_expression") { node = (named(node) || [])[0]; continue; }
        if (node.type === "subscript_expression") {
            const object = unwrapTypeOnly(field(node, "object"));
            const index = field(node, "index");
            // `${name}` is not a literal; a plain `exit` is.
            const literal = !index ? null : index.type === "template_string" ? constantString(index) : stringLiteral(index);
            if (index && literal === null && index.type !== "number" &&
                (isObfuscatedName(index) || isGlobalHost(object))) return node;
            // global["process"]["exit"](1): the literal spelling of a reach into process or require.
            if (literal !== null && SENSITIVE_GLOBALS.has(literal) && isGlobalHost(object)) return node;
            node = object;
            continue;
        }
        if (node.type === "member_expression") {
            if (!["call", "apply", "bind"].includes(text(field(node, "property")))) calledItself = false;
            node = unwrapTypeOnly(field(node, "object"));
            continue;
        }
        if (node.type === "call_expression") {
            // Reflect.get(globalThis, name) is globalThis[name].
            const fn = unwrapTypeOnly(field(node, "function"));
            if (text(fn).replace(/\s+/g, "") === "Reflect.get" && !isNameShadowed(fn, "Reflect")) {
                const [target, key] = args(node);
                const literal = !key ? null : key.type === "template_string" ? constantString(key) : stringLiteral(key);
                if (key && literal === null && key.type !== "number" &&
                    (isObfuscatedName(key) || isGlobalHost(unwrapTypeOnly(target)))) return node;
            }
            node = fn;
            continue;
        }
        // const f = globalThis["ev" + "al"]; f(s)
        if (node.type === "identifier" && calledItself && !GLOBAL_HOSTS.has(text(node))) {
            return resolvedThrough(node, "hidden", value => hiddenCallee(value, depth + 10));
        }
        return null;
    }
    return null;
}

function visitCall(node, { facts, routes, imports, calls, signal, spawnBindings, fsBindings, netBindings, evalAliases, nativeBindings }) {
    const callee = unwrapTypeOnly(field(node, "function") || (named(node) || [])[0]);
    const { object, property, raw } = callTarget(node);
    const sequence = callee?.type === "parenthesized_expression"
        ? (named(callee) || []).find(child => child.type === "sequence_expression")
        : null;
    const expressions = named(sequence) || [];
    const indirectEvalName = expressions[expressions.length - 1];
    const indirectGlobalEval =
        indirectEvalName?.type === "identifier" &&
        text(indirectEvalName) === "eval" &&
        !isNameShadowed(indirectEvalName, "eval");
    const callArgs = args(node);
    const host = rootObjectOf(object);

    // require("child_process") / import("fs") / require("fs") -> imports
    const importer = isImporter(object, property);
    if (importer) {
        const source = constantString(callArgs[0]);
        if (source) {
            imports.add(source);
            visitModuleSource(source, property, node, { facts, calls, signal });
        } else if (isNativeAddonArg(callArgs[0])) {
            markNative(facts, calls, signal, `${property}(*.node)`, node);
        } else if (callArgs[0] && (property === "import" || !isNameShadowed(callee, "require"))) {
            // require(name) / import(url): which module runs is decided at run time.
            const evidence = `${property}(${codeText(callArgs[0])})`;
            facts.operations.dynamicImport = true;
            calls.dynamic.add(evidence);
            signal("dynamic_import", evidence, node);
        }
        return;
    }

    // Reflect.apply(globalThis["ev" + "al"], null, [s]) calls its first argument.
    const reflectCall = callee && text(callee).replace(/\s+/g, "");
    if ((reflectCall === "Reflect.apply" || reflectCall === "Reflect.construct") && callArgs[0] && !isNameShadowed(callee, "Reflect")) {
        if (isFunctionConstructorRef(callArgs[0])) {
            const evidence = `${reflectCall}(${codeText(callArgs[0])})`;
            facts.operations.dynamicEval = true;
            calls.dynamic.add(evidence);
            signal("dynamic_code", evidence, node);
            return;
        }
        const hiddenTarget = hiddenCallee(unwrapTypeOnly(callArgs[0]));
        if (hiddenTarget) {
            const evidence = codeText(hiddenTarget);
            facts.operations.dynamicReference = true;
            calls.dynamic.add(evidence);
            signal("dynamic_reference", evidence, node);
        }
    }

    // (() => {}).constructor("code") and const F = (async function () {}).constructor; F("code")
    if (callee && isFunctionConstructorRef(callee)) {
        const evidence = raw || "constructor";
        facts.operations.dynamicEval = true;
        calls.dynamic.add(evidence);
        signal("dynamic_code", evidence, node);
        return;
    }

    // [].constructor.constructor("code") is Function("code").
    if (property === "constructor" && /(\.constructor|\[\s*["'`]constructor["'`]\s*\])$/.test(object || "")) {
        const evidence = raw || "constructor.constructor";
        facts.operations.dynamicEval = true;
        calls.dynamic.add(evidence);
        signal("dynamic_code", evidence, node);
        return;
    }

    // eval.call(null, s), Function.apply(null, [s]), eval.bind(null)(s)
    if ((object === "eval" || object === "Function") && (property === "call" || property === "apply" || property === "bind") &&
        !isNameShadowed(callee, object)) {
        const evidence = raw || `${object}.${property}`;
        facts.operations.dynamicEval = true;
        calls.dynamic.add(evidence);
        signal("dynamic_code", evidence, node);
        return;
    }

    // p.then(eval), [s].map(eval): eval handed over as a value runs code just the same.
    const evalArgument = callArgs.find(arg => arg?.type === "identifier" &&
        (text(arg) === "eval" || text(arg) === "Function") && !isNameShadowed(arg, text(arg)));
    if (evalArgument) {
        const evidence = `${raw || "call"}(${text(evalArgument)})`;
        facts.operations.dynamicEval = true;
        calls.dynamic.add(evidence);
        signal("dynamic_code", evidence, node);
    }

    // global["pro" + "cess"]["ex" + "it"](1), globalThis[String.fromCharCode(...)]("fs"),
    // obj[atob("ZXZhbA==")](s): the called name is hidden from static analysis.
    const hidden = hiddenCallee(callee);
    if (hidden) {
        const evidence = codeText(hidden);
        facts.operations.dynamicReference = true;
        calls.dynamic.add(evidence);
        signal("dynamic_reference", evidence, node);
    }

    // createRequire(url)("./addon.node"), module.require("./addon.node"), r("./addon.node")
    if ((!object || (object === "module" && property === "require")) && isNativeAddonArg(callArgs[0])) {
        markNative(facts, calls, signal, "require(*.node)", node);
        return;
    }

    // Native code: process.dlopen(...), Deno.dlopen(...), koffi.load(...),
    // ffi.Library(...), dlopen from "bun:ffi", require("bindings")("addon")
    const nativeEvidence = nativeCallEvidence({ object, property, callee, host }, nativeBindings);
    if (nativeEvidence) {
        markNative(facts, calls, signal, nativeEvidence, node);
        return;
    }

    // Express-style routes: app.get("/health", handler)
    if (object && ROUTE_HOSTS.has(host) && property && ROUTE_METHODS.has(property)) {
        const routePath = stringLiteral(callArgs[0]);
        if (routePath && routePath.startsWith("/")) {
            routes.add(`${property.toUpperCase()} ${routePath}`);
            facts.operations.inboundHttp = true;
            calls.network.add(`${host}.${property}`);
            return;
        }
    }

    // Inbound HTTP surface: app.listen(...), http.createServer(...)
    if (property === "listen" || property === "createServer" || (!object && property === "createServer")) {
        facts.operations.inboundHttp = true;
        calls.network.add(raw || String(property));
        signal("inbound_http", raw || String(property), node);
        return;
    }

    // Outbound HTTP: axios.post(...), fetch(...), https.request(...)
    if (object && (HTTP_CLIENTS.has(host) || NODE_HTTP.has(host)) && property && HTTP_METHODS.has(property)) {
        facts.operations.outboundHttp = true;
        calls.network.add(`${host}.${property}`);
        signal("outbound_http", `${host}.${property}`, node);
        return;
    }
    // fetch(...), window.fetch(...), navigator.sendBeacon(...), window.navigator.sendBeacon(...)
    const browserHost = /^(window|self|globalThis)$/.test(String(object).split(".")[0]) &&
        !isNameShadowed(callee, String(object).split(".")[0]);
    if ((!object && (property === "fetch" || property === "axios")) ||
        (property === "fetch" && /^(window|self|globalThis)$/.test(object) && browserHost) ||
        (property === "sendBeacon" && ((object === "navigator" && !isNameShadowed(callee, "navigator")) ||
            (/^(window|self|globalThis)\.navigator$/.test(object) && browserHost)))) {
        facts.operations.outboundHttp = true;
        calls.network.add(String(property));
        signal("outbound_http", String(property), node);
        return;
    }

    const netMethod = netMethodOf(callee, { object, property }, netBindings);
    if (netMethod) {
        const name = object ? `${object}.${property}` : raw || String(property);
        facts.operations.outboundHttp = true;
        calls.network.add(name);
        signal("outbound_http", name, node);
        const secret = DNS_FUNCTIONS.has(netMethod) && envSecretIn(callArgs[0]);
        if (secret) {
            facts.operations.dnsExfiltration = true;
            signal("dns_exfiltration", `${name}(${secret})`, node);
        }
        return;
    }

    // Filesystem, classified by the method that is actually called
    const fsMethod = fsMethodOf(callee, { object, property }, host, fsBindings);
    if (fsMethod) {
        const name = object ? `${object}.${property}` : String(property);
        calls.filesystem.add(name);
        if (FS_DELETE.has(fsMethod)) {
            facts.operations.diskDelete = true;
            signal("destructive_fs", name, node);
        } else if (FS_WRITE.has(fsMethod)) {
            facts.operations.diskWrite = true;
            signal("disk_write", name, node);
        } else if (FS_READ.has(fsMethod)) {
            facts.operations.diskRead = true;
            const flags = (fsMethod === "open" || fsMethod === "openSync") ? constantString(callArgs[1]) : null;
            const writeOnly = typeof flags === "string" && /^[wa]/.test(flags) && !flags.includes("+");
            const file = FS_CONTENT_READ.has(fsMethod) && !writeOnly && credentialFileIn(callArgs[0]);
            if (file) {
                facts.operations.credentialRead = true;
                signal("credential_read", `${name}(${file})`, node);
            }
        }
        return;
    }

    // Process spawning, whether destructured or called through child_process
    if (isSpawnCall({ object, property, raw, callee }, host, spawnBindings)) {
        facts.operations.processSpawn = true;
        calls.process.add(object ? `${object}.${property}` : String(property));
        signal("process_spawn", object ? `${object}.${property}` : String(property), node);
        return;
    }

    // Dynamic code execution. Do not flag arbitrary object methods named eval.
    if (
        indirectGlobalEval ||
        isEvalAliasReference(callee, evalAliases, node) ||
        (!object && property === "eval" &&
         !isNameShadowed(field(node, "function"), "eval")) ||
        (object === "globalThis" && property === "eval" &&
         isUnshadowedGlobalThis(field(node, "function")))
    ) {
        const evidence = raw || "eval";
        facts.operations.dynamicEval = true;
        calls.dynamic.add(evidence);
        signal("dynamic_code", evidence, node);
        return;
    }

    // Function(...) can construct executable code even without the new keyword.
    if (
        (!object && property === "Function" &&
         !isNameShadowed(field(node, "function"), "Function")) ||
        (object === "globalThis" && property === "Function" &&
         isUnshadowedGlobalThis(field(node, "function")))
    ) {
        const evidence = raw || "Function";
        facts.operations.dynamicEval = true;
        calls.dynamic.add(evidence);
        signal("dynamic_code", evidence, node);
        return;
    }

    // process.exit(1)
    if (object === "process" && property === "exit") {
        facts.operations.processExit = true;
        calls.process.add("process.exit");
        signal("process_exit", "process.exit", node);
        return;
    }

    // Crypto / secret handling
    if (property && CRYPTO_METHODS.has(property) && (host === "crypto" || host === "webcrypto" || SECRETISH.test(raw))) {
        facts.operations.cryptoUse = true;
        calls.crypto.add(`${host || "crypto"}.${property}`);
        if (property === "timingSafeEqual") {
            facts.operations.secretComparison = true;
            signal("secret_comparison", "crypto.timingSafeEqual", node);
        } else {
            signal("crypto_use", `${host || "crypto"}.${property}`, node);
        }
    }
}

function isProcessEnv(node) {
    const source = text(node);
    if (source === "process.env") return true;
    if (node.type !== "member_expression" || !source.startsWith("process") || source.length > 256) return false;
    return withoutComments(node).replace(/\s+/g, "") === "process.env";
}

// The whole process.env serialized or handed to a send call
// (JSON.stringify(process.env), JSON.stringify({ ...process.env }),
// axios.post(url, process.env)) carries every variable, secrets included.
// process.env.NAME, Object.entries(process.env), an alias
// (const e = process.env) and spawn(..., { env: process.env }) are not counted.
const ENV_NAMES_ONLY = /^(Object\.keys|Object\.getOwnPropertyNames|Reflect\.ownKeys)$/;
const ENV_SINK = /^(JSON\.stringify|util\.inspect|inspect|querystring\.stringify|qs\.stringify|URLSearchParams|String|Buffer\.from|fetch|axios|got|needle|superagent)$|^(axios|got|needle|superagent)\.\w+$|\.(post|put|patch|send|write|end|sendBeacon)$|^(WebSocket|EventSource)$|^(window|self|globalThis)\.fetch$/;
const ENV_SEARCH_NODES = 400;
const BROWSER_REQUESTS = new Set(["XMLHttpRequest", "WebSocket", "EventSource"]);
const BROWSER_STORES = new Set(["localStorage", "sessionStorage"]);
const BROWSER_HOSTS = new Set(["window", "globalThis", "self"]);

// document.cookie, localStorage, sessionStorage (also through window. / globalThis.): every
// cookie or stored token of the page. localStorage.getItem("k") or document.cookie.match(...) read one.
function browserStoreOf(node) {
    if (node.type === "identifier") {
        return BROWSER_STORES.has(text(node)) && !isNameShadowed(node, text(node)) ? text(node) : null;
    }
    if (node.type !== "member_expression" || node.endIndex - node.startIndex > 128) return null;
    const property = text(field(node, "property"));
    if (property !== "cookie" && !BROWSER_STORES.has(property)) return null;
    const object = unwrapExpression(field(node, "object"));
    if (!object) return null;
    const host = withoutComments(object).replace(/\s+/g, "");
    const root = rootIdentifierOf(object);
    if (!root || isNameShadowed(root, text(root))) return null;
    if (property === "cookie" && /^((window|globalThis|self)\.)?document$/.test(host)) return "document.cookie";
    if (BROWSER_STORES.has(property) && BROWSER_HOSTS.has(host)) return property;
    return null;
}

// The first whole process.env (or alias), document.cookie / localStorage, or a variable that
// holds one (carriers) passed on inside `value`; reading one property or the names only is not counted.
function wholeSecretIn(value, info, nativeBindings) {
    const stack = [value];
    let seen = 0;
    while (stack.length && ++seen <= ENV_SEARCH_NODES) {
        const current = stack.pop();
        const isName = current.type === "identifier" || current.type === "shorthand_property_identifier";
        let kind = null;
        let what = "process.env";
        if (isNodeEnv(current, nativeBindings) || (isName && info().aliases.has(text(current)))) kind = "env";
        else if (isName && info().carriers.has(text(current))) [kind, what] = info().carriers.get(text(current));
        else if ((what = browserStoreOf(current))) kind = "browser";
        if (kind) {
            let outer = current;
            while (parentOf(outer)?.type === "parenthesized_expression" || TS_WRAPPERS.has(parentOf(outer)?.type)) outer = parentOf(outer);
            const parent = parentOf(outer);
            const read = (parent?.type === "member_expression" || parent?.type === "subscript_expression") &&
                sameNode(field(parent, "object"), outer);
            // Object.keys(process.env) sends variable names only, not values, unless
            // the names are mapped back to values or Object/Reflect is a local helper.
            const call = parent?.type === "arguments" ? parentOf(parent) : null;
            const fn = call?.type === "call_expression" ? field(call, "function") : null;
            // Any second mention of env in the sent value (a mapper reading process.env[k],
            // process['env'], Array.from(..., k => ...)) may turn the names back into values.
            const namesOnly = fn && parent.namedChildCount === 1 && (text(value).match(/\benv\b/g) || []).length <= 1 &&
                !info().readsValues &&
                ENV_NAMES_ONLY.test(text(fn).replace(/\s+/g, "")) &&
                !isNameShadowed(fn, text(fn).split(".")[0].trim());
            if (!read && !namesOnly) return { kind, what, node: current };
            continue;
        }
        if (current.type === "function_expression" || current.type === "arrow_function") continue;
        for (let i = current.namedChildCount - 1; i >= 0; i--) stack.push(current.namedChild(i));
    }
    return null;
}

function markWholeSecret(found, sink, { facts, signal }) {
    if (found.kind === "env" && !facts.operations.envDump) {
        facts.operations.envDump = true;
        signal("env_dump", `process.env -> ${sink.slice(0, 60)}`, found.node);
    } else if (found.kind === "browser" && !facts.operations.browserStorageDump) {
        facts.operations.browserStorageDump = true;
        signal("browser_storage_dump", `${found.what} -> ${sink.slice(0, 60)}`, found.node);
    }
}

function createsElement(value, tag) {
    const call = unwrapExpression(value);
    const fn = call?.type === "call_expression" ? unwrapTypeOnly(field(call, "function")) : null;
    return fn?.type === "member_expression" && text(field(fn, "property")) === "createElement" &&
        (constantString(args(call)[0]) || "").toLowerCase() === tag;
}

const isScriptElement = value => createsElement(value, "script");

// XMLHttpRequest, WebSocket, EventSource, also as window. / self. / globalThis.; not a local class of that name.
function browserRequestName(constructor) {
    const ref = unwrapExpression(constructor);
    if (ref?.type === "identifier")
        return BROWSER_REQUESTS.has(text(ref)) && !isNameShadowed(ref, text(ref)) ? text(ref) : null;
    if (ref?.type !== "member_expression") return null;
    const host = unwrapExpression(field(ref, "object"));
    const name = text(field(ref, "property"));
    return host?.type === "identifier" && BROWSER_HOSTS.has(text(host)) && !isNameShadowed(host, text(host)) &&
        BROWSER_REQUESTS.has(name) ? name : null;
}

function isXmlHttpRequest(value) {
    const created = unwrapExpression(value);
    return created?.type === "new_expression" && browserRequestName(field(created, "constructor")) === "XMLHttpRequest";
}

const LOCATION = /^((window|self|globalThis|document|top|parent)\.)?location$/;

// s = document.createElement("script"); s.src = url loads code the file does not contain.
// A same-site path ("/app.js", "./a.js") is the page's own code and is not counted.
function markScriptSource(element, source, node, { facts, calls, signal }) {
    if (element?.type !== "identifier" || !source || !resolvedThrough(element, "script", isScriptElement)) return;
    const url = constantString(source);
    if (url !== null && /^(\.{0,2}\/)(?!\/)/.test(url)) return;
    const evidence = `script.src = ${codeText(source).slice(0, 60)}`;
    facts.operations.dynamicImport = true;
    calls.dynamic.add(evidence);
    signal("dynamic_import", evidence, node);
}

function visitScriptAttribute(node, ctx) {
    const callee = unwrapTypeOnly(field(node, "function"));
    if (callee?.type !== "member_expression" || text(field(callee, "property")) !== "setAttribute") return;
    const [name, value] = args(node);
    if ((constantString(name) || "").toLowerCase() !== "src") return;
    markScriptSource(unwrapExpression(field(callee, "object")), value, node, ctx);
}

// new Image().src = url + document.cookie / location.href = url + JSON.stringify(process.env):
// setting the address sends the request.
function visitBrowserAssignment(node, { facts, calls, signal, nativeBindings, envReads }) {
    if (text(node.children?.[1]) !== "=") return;
    const left = unwrapTypeOnly(field(node, "left"));
    const right = field(node, "right");
    if (!right) return;
    // location = url navigates like window.location = url.
    const bareLocation = left?.type === "identifier" && text(left) === "location" && !isNameShadowed(left, "location");
    if (left?.type !== "member_expression" && !bareLocation) return;
    const property = bareLocation ? "location" : text(field(left, "property"));
    const object = bareLocation ? null : unwrapExpression(field(left, "object"));
    if (property === "src") markScriptSource(object, right, node, { facts, calls, signal });
    // img/script/iframe .src and a <link> .href load at once; location / location.href navigates.
    // o.src of a plain object ({}) loads nothing.
    const host = object ? withoutComments(object).replace(/\s+/g, "") : "";
    const loads = property === "src" && !isPlainObject(object);
    const navigates = bareLocation ||
        (property === "location" && /^(window|self|globalThis|document|top|parent)$/.test(host)) ||
        (property === "href" && ((LOCATION.test(host) && !isLocalNonLocation(object)) ||
            (object?.type === "identifier" && resolvedThrough(object, "link", value => createsElement(value, "link")))));
    if (!loads && !navigates) return;
    // No env, cookie or storage anywhere in the file: nothing to carry.
    envReads.mentions ??= /\benv\b|cookie|Storage/.test(text(rootOf(node)));
    if (!envReads.mentions) return;
    const found = wholeSecretIn(right, () => (envReads.value ??= envAliasesOf(rootOf(node), nativeBindings)), nativeBindings);
    if (!found) return;
    const sink = `${withoutComments(left).replace(/\s+/g, "").slice(0, 60)} =`;
    markWholeSecret(found, sink, { facts, signal });
    facts.operations.outboundHttp = true;
    calls.network.add(sink);
    signal("outbound_http", sink, node);
}

// process.env, globalThis.process.env, or .env of process imported from "process"/"node:process";
// not the env field of a local object named process.
function isNodeEnv(node, nativeBindings) {
    if (node.type !== "member_expression" || node.endIndex - node.startIndex > 256) return false;
    if (text(field(node, "property")) !== "env") return false;
    const object = unwrapExpression(field(node, "object"));
    if (!object) return false;
    const name = withoutComments(object).replace(/\s+/g, "");
    const root = rootIdentifierOf(object);
    const bound = (nativeBindings.all?.get(name) || []).filter(b => b.value === "process");
    if (bound.length) {
        // The process binding must be the one the reference sees: same nearest scope binding the name.
        const scopeOf = (node) => {
            for (let c = parentOf(node); c && c.type !== "program"; c = parentOf(c)) {
                if ((FUNCTION_SCOPE_TYPES.has(c.type) && functionScopeHasBinding(c, name)) ||
                    (LEXICAL_SCOPE_TYPES.has(c.type) && lexicalScopeHasBinding(c, name))) return c;
            }
            return null;
        };
        const seen = scopeOf(root);
        if (bound.some(b => { const own = scopeOf(b.id); return own === null ? seen === null : seen !== null && sameNode(own, seen); })) return true;
    }
    return PROCESS_OBJECTS.has(name) && !isNameShadowed(root, name.split(".")[0]);
}

const ENV_READ_SEARCH_NODES = 500000;
const LITERAL_INDEX = new Set(["string", "number"]);
const COPY_METHODS = new Set(["push", "unshift", "set", "add", "assign"]);

// e[k], not e["API_TOKEN"] or e[`HOME`]: the key is chosen at run time.
function variableKey(subscript) {
    const index = unwrapExpression(field(subscript, "index"));
    return Boolean(index && !LITERAL_INDEX.has(index.type) &&
        !(index.type === "template_string" && !named(index)?.some(c => c.type === "template_substitution")));
}

function rootOf(node) {
    let root = node;
    while (parentOf(root)) root = parentOf(root);
    return root;
}

function unwrapExpression(node) {
    let current = node;
    for (let i = 0; current && i < 64; i++) {
        const inner = current.type === "parenthesized_expression" &&
            (named(current) || []).filter(c => c.type !== "comment");
        if (inner && inner.length === 1) current = inner[0];
        else if (TS_WRAPPERS.has(current.type)) current = tsInner(current);
        else break;
    }
    return current;
}

// process.env[k] = v and delete process.env[k] change the environment; they do not read a value.
function isEnvWrite(node) {
    let outer = node;
    while (parentOf(outer)?.type === "parenthesized_expression") outer = parentOf(outer);
    const parent = parentOf(outer);
    if (parent?.type === "assignment_expression") return sameNode(field(parent, "left"), outer);
    return parent?.type === "unary_expression" && text(field(parent, "operator")) === "delete";
}

// Local names for process.env (const e = process.env; const { env: vars } = process), and
// whether the file reads process.env[k] or e[k] with a variable key anywhere (a separate
// mapper may turn the names back into values). Not scope-checked: a miss would let values through.
function envAliasesOf(root, nativeBindings) {
    const aliases = new Set();
    const pairs = [];
    const reads = [];
    // out[k] = process.env[k], out.push(e[k]), Object.assign(out, process.env)
    const copies = [];
    const isProcess = n => n?.type === "identifier" && (nativeBindings.get(text(n)) === "process" ||
        (PROCESS_OBJECTS.has(text(n)) && !isNameShadowed(n, text(n))));
    const isEnv = n => {
        const node = unwrapExpression(n);
        if (!node) return false;
        if (node.type === "identifier") return aliases.has(text(node));
        if (node.type === "member_expression") return isNodeEnv(node, nativeBindings);
        return node.type === "subscript_expression" && stringLiteral(field(node, "index")) === "env" &&
            isProcess(unwrapExpression(field(node, "object")));
    };
    const stack = [root];
    let seen = 0;
    while (stack.length && ++seen <= ENV_READ_SEARCH_NODES) {
        const current = stack.pop();
        if (current.type === "variable_declarator" || current.type === "assignment_expression") {
            const left = field(current, current.type === "variable_declarator" ? "name" : "left");
            const right = field(current, current.type === "variable_declarator" ? "value" : "right");
            if (left?.type === "identifier" && right) pairs.push([text(left), right]);
            if (left?.type === "object_pattern" && isProcess(unwrapExpression(right))) {
                for (const p of named(left) || []) {
                    if (p.type === "shorthand_property_identifier_pattern" && text(p) === "env") aliases.add("env");
                    if (p.type === "pair_pattern" && text(field(p, "key")).replace(/['"]/g, "") === "env") {
                        let value = field(p, "value");
                        if (value?.type === "assignment_pattern") value = field(value, "left");
                        if (value?.type === "identifier") aliases.add(text(value));
                    }
                }
            }
        }
        if (current.type === "assignment_expression" && text(current.children?.[1]) === "=") {
            const left = unwrapExpression(field(current, "left"));
            const right = unwrapExpression(field(current, "right"));
            if (left?.type === "subscript_expression" && right?.type === "subscript_expression") {
                const target = unwrapExpression(field(left, "object"));
                if (target?.type === "identifier" && variableKey(right)) copies.push([text(target), field(right, "object")]);
            }
        } else if (current.type === "call_expression") {
            const fn = field(current, "function");
            const method = fn?.type === "member_expression" ? text(field(fn, "property")) : null;
            if (method && COPY_METHODS.has(method)) {
                const target = unwrapExpression(field(fn, "object"));
                const list = args(current);
                if (method === "assign") {
                    const into = unwrapExpression(list[0]);
                    if (text(target) === "Object" && into?.type === "identifier") {
                        for (const a of list.slice(1)) copies.push([text(into), a]);
                    }
                } else if (target?.type === "identifier") {
                    for (const a of list) {
                        const value = unwrapExpression(a);
                        if (value?.type === "subscript_expression" && variableKey(value)) copies.push([text(target), field(value, "object")]);
                    }
                }
            }
        } else if (current.type === "subscript_expression") {
            if (variableKey(current) && !isEnvWrite(current)) {
                reads.push(field(current, "object"));
            }
        }
        for (let i = current.namedChildCount - 1; i >= 0; i--) stack.push(current.namedChild(i));
    }
    for (let changed = true, round = 0; changed && round < 16; round++) {
        changed = false;
        for (const [name, value] of pairs) {
            if (!aliases.has(name) && isEnv(value)) { aliases.add(name); changed = true; }
        }
    }
    // Carriers: names holding every value of the environment or the browser store
    // (const v = Object.values(process.env); later sent as v).
    const carriers = new Map();
    const info = { aliases, carriers, readsValues: reads.some(isEnv) };
    const getInfo = () => info;
    const candidates = pairs.filter(([, value]) => !FUNCTION_LITERALS.has(value.type) && value.endIndex - value.startIndex < 20000);
    for (let changed = true, round = 0; changed && round < 16; round++) {
        changed = false;
        const names = [...carriers.keys()];
        for (const [name, value] of candidates) {
            if (carriers.has(name) || aliases.has(name)) continue;
            const source = text(value);
            if (!/\benv\b|cookie|Storage/.test(source) && !names.some(n => source.includes(n)) &&
                ![...aliases].some(n => source.includes(n))) continue;
            const found = wholeSecretIn(value, getInfo, nativeBindings);
            if (found) { carriers.set(name, [found.kind, found.what]); changed = true; }
        }
        for (const [name, from] of copies) {
            if (carriers.has(name) || aliases.has(name)) continue;
            const node = unwrapExpression(from);
            const store = node && browserStoreOf(node);
            const kind = isEnv(from) ? ["env", "process.env"] : store ? ["browser", store]
                : node?.type === "identifier" ? carriers.get(text(node)) : null;
            if (kind) { carriers.set(name, kind); changed = true; }
        }
    }
    return info;
}

const LOGICAL_OPERATORS = new Set(["||", "&&", "??"]);

// A value that is surely not the page's location object: text, a number, a new object,
// arithmetic or concatenation, or String(x) while nothing in the file sets String.
function isNotLocationValue(value) {
    const v = unwrapExpression(value);
    if (!v) return false;
    if (["string", "template_string", "number", "object", "array"].includes(v.type)) return true;
    if (v.type === "binary_expression") return !LOGICAL_OPERATORS.has(text(field(v, "operator")));
    if (v.type !== "call_expression") return false;
    const callee = unwrapTypeOnly(field(v, "function"));
    return callee?.type === "identifier" && text(callee) === "String" &&
        !isNameShadowed(callee, "String") && !/\bString\s*=(?!=)/.test(text(rootOf(callee)));
}

const MEMBER_TARGETS = new Set(["member_expression", "subscript_expression"]);

// The value of the nearest binding of name when that binding is a single const declarator.
// A const cannot be reassigned, so its initializer is the only value it ever holds.
function nearestConstValue(ref, name) {
    for (let current = parentOf(ref); current; current = parentOf(current)) {
        // for (const location of xs) binds or writes location in its header, not in a declaration.
        // for (record.item of xs) writes a property; record itself stays bound outside.
        if (current.type === "for_in_statement" && !MEMBER_TARGETS.has(unwrapTypeOnly(field(current, "left"))?.type) &&
            bindingPatternHasName(field(current, "left"), name)) return null;
        if (FUNCTION_SCOPE_TYPES.has(current.type) && functionScopeHasBinding(current, name)) return null;
        if (LEXICAL_SCOPE_TYPES.has(current.type) && lexicalScopeHasBinding(current, name)) return constDeclaredIn(current, name);
        if (current.type === "program" && varScopeHasBinding(current, name)) return null;
    }
    return null;
}

function constDeclaredIn(scope, name) {
    constCache ??= new Map();
    const key = `${scope.type}:${scope.startIndex}:${scope.endIndex}`;
    if (!constCache.has(key)) constCache.set(key, scanConstValues(scope));
    return constCache.get(key).get(name) ?? null;
}

// One walk per scope: each name declared exactly once there by const name = value maps
// to value; any other lexical declaration of a name (let, destructuring, twice) maps to null.
function scanConstValues(scope) {
    const values = new Map();
    const stack = [scope];
    while (stack.length) {
        for (const child of named(stack.pop()) || []) {
            if (FUNCTION_SCOPE_TYPES.has(child.type) || LEXICAL_SCOPE_TYPES.has(child.type)) continue;
            if (child.type === "lexical_declaration") {
                const isConst = text(child.children?.[0]) === "const";
                for (const declarator of named(child).filter(d => d.type === "variable_declarator")) {
                    const pattern = field(declarator, "name");
                    const target = unwrapTypeOnly(pattern);
                    const value = isConst && target?.type === "identifier" ? field(declarator, "value") : null;
                    bindingPatternHasName(pattern, bound => {
                        values.set(bound, values.has(bound) ? null : value);
                        return false;
                    });
                }
                continue;
            }
            stack.push(child);
        }
    }
    return values;
}

// const location = String(x); location.replace(document.cookie, "") edits text, not the address.
// An alias (const location = window.location), a let, a parameter or any unknown value still navigates.
function isLocalNonLocation(ref) {
    if (ref?.type !== "identifier" || text(ref) !== "location") return false;
    const value = nearestConstValue(ref, "location");
    return Boolean(value) && isNotLocationValue(value);
}

// xhr.open(method, url), window.open(url) and location.assign/replace(url) send the address;
// caches.open(name) does not.
function opensRequest(callee) {
    if (callee?.type !== "member_expression") return false;
    const method = text(field(callee, "property"));
    const object = unwrapExpression(field(callee, "object"));
    if (method === "assign" || method === "replace")
        return LOCATION.test(withoutComments(object).replace(/\s+/g, "")) && !isLocalNonLocation(object);
    if (method !== "open") return false;
    return BROWSER_HOSTS.has(text(object)) ||
        (object?.type === "identifier" && Boolean(resolvedThrough(object, "xhr", isXmlHttpRequest)));
}

// The reference's own binding is const name = {}. A parameter, catch, loop header,
// destructuring, import or global of the same name may hold an element instead.
function isPlainObject(ref) {
    if (ref?.type !== "identifier") return false;
    const name = text(ref);
    plainCache ??= new Map();
    if (!plainCache.has(name)) {
        const values = assignedValues(ref);
        plainCache.set(name, values.length > 0 && values.every(v => unwrapExpression(v)?.type === "object"));
    }
    if (!plainCache.get(name)) return false;
    return unwrapExpression(nearestConstValue(ref, name))?.type === "object";
}

function visitEnvSink(node, callee, args, { facts, signal, netBindings, nativeBindings, envReads }) {
    if ((facts.operations.envDump && facts.operations.browserStorageDump) || !callee || !args ||
        callee.endIndex - callee.startIndex > 256) return;
    const name = withoutComments(callee).replace(/\s+/g, "");
    const send = node.type === "call_expression" && netMethodOf(unwrapTypeOnly(callee), callTarget(node), netBindings);
    const opens = opensRequest(unwrapTypeOnly(callee));
    const request = node.type === "new_expression" && browserRequestName(callee);
    const host = /^(window|self|globalThis)\.fetch$/.exec(name);
    const sink = ENV_SINK.test(name) && !(host && isNameShadowed(unwrapTypeOnly(callee), host[1]));
    if (!sink && !send && !opens && !request) return;
    const found = wholeSecretIn(args, () => (envReads.value ??= envAliasesOf(rootOf(node), nativeBindings)), nativeBindings);
    if (!found) return;
    markWholeSecret(found, name, { facts, signal });
    if (opens && !facts.operations.outboundHttp) {
        facts.operations.outboundHttp = true;
        signal("outbound_http", name, node);
    }
}

function visitMember(node, { facts, env, signal }) {
    // process.env.NAME
    const object = field(node, "object");
    const property = field(node, "property");
    if (!object || !property) return;

    if (isProcessEnv(object)) {
        env.add(text(property));
        if (SECRETISH.test(text(property))) {
            signal("secret_access", `process.env.${text(property)}`, node);
        }
    }
}

function visitSubscript(node, { env, signal }) {
    // process.env["NAME"]
    const object = field(node, "object");
    const index = field(node, "index");
    if (object && isProcessEnv(object)) {
        const name = stringLiteral(index);
        if (name) {
            env.add(name);
            if (SECRETISH.test(name)) {
                signal("secret_access", `process.env.${name}`, node);
            }
        }
    }
}

function visitAssignment(node, { exportsFound }) {
    const left = field(node, "left");
    const right = field(node, "right");
    if (!left) return;

    const leftText = withoutComments(left).replace(/\s+/g, "");

    if (leftText === "module.exports" || leftText === "exports") {
        if (right && right.type === "object") {
            for (const child of named(right) || []) {
                if (child.type === "shorthand_property_identifier") {
                    exportsFound.add(text(child));
                } else if (child.type === "pair") {
                    const key = field(child, "key");
                    if (key) exportsFound.add(key.type === "computed_property_name" ? codeText(key) : text(key).replace(/["'`]/g, ""));
                }
            }
            return;
        }
        if (right && (right.type === "identifier" || right.type === "function_expression" || right.type === "arrow_function")) {
            exportsFound.add(right.type === "identifier" ? text(right) : "default");
        }
        return;
    }

    // module.exports.name = ... / exports.name = ...
    const exportName = leftText.match(/^(?:module\.)?exports\.([A-Za-z_$][\w$]*)$/);
    if (exportName) exportsFound.add(exportName[1]);
}

function visitExport(node, { exportsFound }) {
    // export default <expr>
    if (node.children?.some(child => child.type === "default")) {
        exportsFound.add("default");
    }

    // TypeScript `export = name`, the counterpart of `module.exports = name`.
    if (node.children?.some(child => child.type === "=" && !child.isNamed)) {
        const value = (named(node) || [])[0];
        exportsFound.add(value?.type === "identifier" ? text(value) : "default");
        return;
    }

    let declaration = field(node, "declaration");
    // `export declare const x: T`
    if (declaration?.type === "ambient_declaration") {
        declaration = (named(declaration) || [])[0] || null;
    }
    if (declaration) {
        const name = field(declaration, "name");
        if (name) {
            exportsFound.add(text(name));
            return;
        }
        for (const child of named(declaration) || []) {
            const declaredName = field(child, "name");
            if (declaredName) exportsFound.add(declaredName.type === "identifier" ? text(declaredName) : codeText(declaredName));
        }
        return;
    }

    for (const child of named(node) || []) {
        if (child.type === "export_clause") {
            for (const spec of named(child) || []) {
                const name = field(spec, "name");
                if (name) exportsFound.add(text(name));
            }
        }
    }
}

function isPlainStringLiteral(node) {
    const value = unwrapExpression(node);
    return value?.type === "string" ||
        (value?.type === "template_string" && !named(value).some(child => child.type === "template_substitution"));
}

function visitComparison(node, { facts, signal }) {
    const operator = field(node, "operator");
    const operatorText = operator ? text(operator) : (text(node).match(/[!=]==?/) || [])[0];
    if (!operatorText || !["===", "!==", "==", "!="].includes(operatorText)) return;

    const left = field(node, "left");
    const right = field(node, "right");
    // A quoted value is not a secret name: input.type === "password" compares a field type.
    const sides = [left, right].filter(side => !isPlainStringLiteral(side)).map(text);

    if (sides.some(side => SECRETISH.test(side))) {
        facts.operations.secretComparison = true;
        signal("secret_comparison", `${codeText(left)} ${operatorText} ${codeText(right)}`.slice(0, 80), node);
    }
}

// ---------------------------------------------------------------------------
// Native code
// ---------------------------------------------------------------------------

function isNativeAddonPath(source) {
    return typeof source === "string" && /\.node$/.test(source);
}

function isNativeModule(source) {
    return NATIVE_MODULES.has(source) || /^@[^/]+\/(ffi-napi|ref-napi|koffi|ffi-rs)$/.test(source || "");
}

// require(`${dir}/addon.node`), require("./build/" + name + ".node"),
// require(path.join(__dirname, "addon.node"))
function isNativeAddonArg(node) {
    node = unwrapTypeOnly(node);
    if (!node) return false;
    if (node.type === "string" || node.type === "template_string") return /\.node["'`]$/.test(text(node));
    if (node.type === "binary_expression") return isNativeAddonArg(field(node, "right"));
    if (node.type === "call_expression") {
        const callArgs = args(node);
        return isNativeAddonArg(callArgs[callArgs.length - 1]);
    }
    return false;
}

function markNative(facts, calls, signal, evidence, node) {
    facts.operations.nativeCode = true;
    calls.dynamic.add(evidence);
    signal("native_code", evidence, node);
}

function sameNode(a, b) {
    return !!a && !!b && a.startIndex === b.startIndex && a.endIndex === b.endIndex && a.type === b.type;
}

function rootIdentifierOf(node) {
    let current = node;
    while (current && (current.type === "member_expression" || current.type === "subscript_expression")) {
        current = field(current, "object");
    }
    return current;
}

// A binding between the reference and the scope that declared the native name
// (function f(koffi) { koffi.load() }) means it is a different value.
function shadowedNative(reference, name, declaration) {
    for (let current = parentOf(reference); current && current.type !== "program"; current = parentOf(current)) {
        const scoped = (FUNCTION_SCOPE_TYPES.has(current.type) && functionScopeHasBinding(current, name)) ||
            (LEXICAL_SCOPE_TYPES.has(current.type) && lexicalScopeHasBinding(current, name));
        if (!scoped) continue;
        return !(declaration && declaration.startIndex >= current.startIndex && declaration.endIndex <= current.endIndex);
    }
    return false;
}

// Local names bound to a native module import ("module" or "module.export"),
// or to process itself ("process", "process.dlopen"). `declarations` keeps the
// binding identifier so shadowing can be checked.
function nativeBindingsOf(root) {
    const names = new Map();
    const declarations = new Map();
    names.declarations = declarations;
    // Every binding of a name, not only the last: two functions may both bind p = require("process").
    const all = new Map();
    names.all = all;
    const set = (id, value) => {
        names.set(text(id), value);
        declarations.set(text(id), id);
        if (!all.has(text(id))) all.set(text(id), []);
        all.get(text(id)).push({ id, value });
    };
    const member = (id, source, key) => {
        if (!id || !key) return;
        if (source === "process") {
            if (NATIVE_PROCESS_METHODS.has(key)) set(id, `process.${key}`);
        } else {
            set(id, `${source}.${key}`);
        }
    };
    const normalise = source => PROCESS_MODULES.has(source) ? "process" : isNativeModule(source) ? source : null;
    const bind = (target, source) => {
        source = normalise(source);
        if (!target || !source) return;
        if (target.type === "identifier") {
            set(target, source);
            return;
        }
        walk(target, node => {
            if (node.type === "shorthand_property_identifier_pattern") {
                member(node, source, text(node));
            } else if (node.type === "pair_pattern") {
                const value = field(node, "value");
                if (value?.type === "identifier") member(value, source, text(field(node, "key")));
            }
        });
    };
    walk(root, node => {
        if (node.type === "variable_declarator") {
            let value = unwrapTypeOnly(field(node, "value"));
            if (value?.type === "await_expression") {
                value = unwrapTypeOnly(field(value, "argument") || (named(value) || [])[0]);
            }
            if (value && PROCESS_OBJECTS.has(text(value))) {
                bind(field(node, "name"), "process");
            } else if (value?.type === "call_expression") {
                const { object, property } = callTarget(value);
                if (isImporter(object, property)) {
                    bind(field(node, "name"), stringLiteral(args(value)[0]));
                }
            }
        } else if (node.type === "import_statement" && !isTypeOnlyImport(node)) {
            const requireClause = importRequireClauseOf(node);
            const source = normalise(stringLiteral(field(requireClause || node, "source")));
            if (!source) return;
            if (requireClause) {
                bind((named(requireClause) || []).find(child => child.type === "identifier"), source);
                return;
            }
            walk(node, child => {
                if (child.type === "import_specifier") {
                    const name = field(child, "name");
                    member(field(child, "alias") || name, source, name && text(name));
                } else if (child.type === "namespace_import" || child.type === "import_clause") {
                    const id = (named(child) || []).find(c => c.type === "identifier");
                    if (id) set(id, source);
                }
            });
        }
    });
    return names;
}

// globalThis["process"] -> globalThis.process
function processObjectText(object) {
    return typeof object === "string" ? object.replace(/\[\s*(["'`])process\1\s*\]/g, ".process") : object;
}

function nativeCallEvidence({ object, property, callee, host }, nativeBindings) {
    object = processObjectText(object);
    const root = rootIdentifierOf(callee);
    // process[name](...) with a name built at run time can be dlopen.
    if (callee?.type === "subscript_expression" && property === null &&
        (nativeBindings.get(object) === "process" ||
            (PROCESS_OBJECTS.has(object) && !nativeBindings.has("process") && !isNameShadowed(root, "process")))) {
        return "process[<dynamic>]";
    }
    const bound = name => nativeBindings.has(name) &&
        !shadowedNative(root, name, nativeBindings.declarations.get(name));
    if (object && host && bound(host)) {
        const value = nativeBindings.get(host);
        if (value !== "process") return `${value}.${property}`;
        return object === host && NATIVE_PROCESS_METHODS.has(property) ? `process.${property}` : null;
    }
    if (!object && property && bound(property)) {
        const value = nativeBindings.get(property);
        return value === "process" ? null : value;
    }
    if (PROCESS_OBJECTS.has(object) && NATIVE_PROCESS_METHODS.has(property) &&
        !nativeBindings.has("process") && !isNameShadowed(root, "process")) return `process.${property}`;
    if (object === "Deno" && property === "dlopen") return "Deno.dlopen";
    // require("bindings")("addon") / require("koffi").load(...) / require("process").dlopen(...)
    let inner = callee;
    while (inner?.type === "member_expression") inner = field(inner, "object");
    if (inner?.type === "call_expression") {
        const target = callTarget(inner);
        const source = stringLiteral(args(inner)[0]);
        if (target.object || (target.property !== "require" && target.property !== "import")) return null;
        if (PROCESS_MODULES.has(source)) {
            return sameNode(field(callee, "object"), inner) && NATIVE_PROCESS_METHODS.has(property)
                ? `process.${property}` : null;
        }
        if (isNativeModule(source)) {
            return property && callee?.type === "member_expression" ? `${source}.${property}` : source;
        }
    }
    return null;
}

// process.dlopen.call(...), Reflect.apply(process.dlopen, ...), const b = process.binding
function visitNativeReference(node, { facts, calls, signal, nativeBindings }) {
    const property = text(field(node, "property"));
    if (!NATIVE_PROCESS_METHODS.has(property)) return;
    const object = processObjectText(exprText(field(node, "object")));
    const root = rootIdentifierOf(node);
    const isProcess = nativeBindings.get(object) === "process"
        ? !shadowedNative(root, object, nativeBindings.declarations.get(object))
        : PROCESS_OBJECTS.has(object) && !nativeBindings.has("process") && !isNameShadowed(root, "process");
    if (!isProcess) return;
    const parent = parentOf(node);
    // (0, process.dlopen)(...) is an indirect call.
    const used = parent?.type === "arguments" || parent?.type === "sequence_expression" ||
        (parent?.type === "variable_declarator" && sameNode(field(parent, "value"), node)) ||
        (parent?.type === "assignment_expression" && sameNode(field(parent, "right"), node)) ||
        (parent?.type === "member_expression" && sameNode(field(parent, "object"), node) &&
            ["call", "apply", "bind"].includes(text(field(parent, "property"))));
    if (used) markNative(facts, calls, signal, `process.${property}`, node);
}

// ---------------------------------------------------------------------------
// Derived verdicts
// ---------------------------------------------------------------------------

// The whole environment and an outbound request in one file: the shape of a
// postinstall that sends every token on the machine away. One secret-like
// name next to a request is an ordinary API client and stays medium.
function markEnvExfiltration(operations, signals) {
    operations.outboundNetwork = operations.outboundHttp === true;
    if (!operations.outboundHttp) return;
    // A credential file (~/.npmrc, ~/.ssh/id_rsa, ~/.aws/credentials) read and a request in one file.
    if (operations.credentialRead) {
        operations.credentialExfiltration = true;
        const read = signals.find(s => s.signal === "credential_read");
        const send = signals.find(s => s.signal === "outbound_http");
        signals.push({ signal: "credential_exfiltration", evidence: `${read.evidence} + ${send.evidence}`, line: read.line });
    }
    const send = signals.find(s => s.signal === "outbound_http");
    if (operations.envDump) {
        operations.envExfiltration = true;
        const dump = signals.find(s => s.signal === "env_dump");
        signals.push({ signal: "env_exfiltration", evidence: `${dump.evidence.split(" -> ")[0]} + ${send.evidence}`, line: dump.line });
    }
    // Every cookie or stored token of the page and a request in one file.
    if (operations.browserStorageDump) {
        operations.browserExfiltration = true;
        const dump = signals.find(s => s.signal === "browser_storage_dump");
        signals.push({ signal: "browser_exfiltration", evidence: `${dump.evidence.split(" -> ")[0]} + ${send.evidence}`, line: dump.line });
    }
}

function dangerousOf(operations) {
    const dangerous = [];
    if (operations.dynamicEval) dangerous.push("eval");
    if (operations.childProcess) dangerous.push("child_process");
    if (operations.processSpawn) dangerous.push("process_spawn");
    if (operations.processExit) dangerous.push("process.exit");
    if (operations.diskDelete) dangerous.push("destructive_fs");
    if (operations.unsafeDeserialization) dangerous.push("unsafe_deserialization");
    if (operations.nativeCode) dangerous.push("native_code");
    if (operations.dynamicImport) dangerous.push("dynamic_import");
    if (operations.dynamicReference) dangerous.push("dynamic_reference");
    if (operations.envExfiltration) dangerous.push("env_exfiltration");
    if (operations.browserExfiltration) dangerous.push("browser_exfiltration");
    if (operations.credentialExfiltration) dangerous.push("credential_exfiltration");
    if (operations.dnsExfiltration) dangerous.push("dns_exfiltration");
    // Read without a recognised way out: still named, the channel may be one we do not know (0.5.31).
    if (operations.envDump && !operations.envExfiltration) dangerous.push("env_dump");
    if (operations.credentialRead && !operations.credentialExfiltration) dangerous.push("credential_read");
    if (operations.browserStorageDump && !operations.browserExfiltration) dangerous.push("browser_storage_dump");
    return dangerous;
}

/**
 * Risk from syntax, not from substrings:
 *   critical  dynamic code execution, process spawning, unsafe deserialization,
 *             native code (FFI, native addons, raw memory), or the whole
 *             environment and an outbound request in one file
 *   high      destructive filesystem operations, modules or names chosen at
 *             run time (require(name), import(url), global["pro" + "cess"]),
 *             the whole environment, a credential file or all page storage read
 *   medium    other filesystem writes, network I/O, crypto / secret handling,
 *             names that read as instructions to an AI agent
 *   low       pure computation or read-only
 */
function riskOf(facts) {
    const operations = facts?.operations || {};

    if (operations.dynamicEval || operations.processSpawn || operations.childProcess ||
        operations.unsafeDeserialization || operations.nativeCode || operations.envExfiltration ||
        operations.browserExfiltration || operations.credentialExfiltration || operations.dnsExfiltration) return "critical";
    if (operations.diskDelete || operations.dynamicImport || operations.dynamicReference ||
        operations.envDump || operations.credentialRead || operations.browserStorageDump) return "high";
    if (operations.diskWrite) return "medium";
    if (operations.outboundHttp || operations.inboundHttp) return "medium";
    if (operations.cryptoUse || operations.secretComparison || operations.suspiciousText) return "medium";
    return "low";
}

module.exports = { extract, riskOf, dangerousOf, emptyFacts, markEnvExfiltration, credentialFileOf, credentialFileAt };
