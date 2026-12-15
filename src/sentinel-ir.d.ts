export type Language = "javascript" | "typescript" | "tsx" | "python" | "rust";
export type LanguageOption = Language | "js" | "ts" | "py" | "rs" | (string & {});
export type Risk = "low" | "medium" | "high" | "critical";
export type AnalysisStatus = "complete" | "incomplete";
export type Objective =
    | "security_refactor"
    | "filesystem_simplification"
    | "network_stability"
    | "stability_repair"
    | "general_optimization";

export interface AnalyzeOptions {
    target?: string;
    language?: LanguageOption;
    pressure?: number;
    confidence?: number;
    budget?: number;
    consecutiveFailures?: number;
}

export interface ParseError {
    line: number;
    column: number;
    kind: "missing" | "unexpected" | "unclosed";
    expected?: string;
}

export interface RiskSignal {
    signal: string;
    evidence: string;
    line: number;
}

export interface Operations {
    inboundHttp: boolean;
    /** Any outbound request; since 0.5.28 also DNS, sockets and e-mail. Kept for compatibility: outboundNetwork says the same. */
    outboundHttp: boolean;
    /** Since 0.5.29: any outbound network use (HTTP, DNS, raw sockets, e-mail); the same value as outboundHttp. */
    outboundNetwork?: boolean;
    diskRead: boolean;
    diskWrite: boolean;
    diskDelete: boolean;
    dynamicEval: boolean;
    processSpawn: boolean;
    childProcess: boolean;
    processExit: boolean;
    cryptoUse: boolean;
    secretComparison: boolean;
    unsafeDeserialization: boolean;
    nativeCode: boolean;
    /** Since 0.5.12: require(name), import(url), __import__(name). */
    dynamicImport?: boolean;
    /** Since 0.5.12: global["pro" + "cess"], getattr(os, name). */
    dynamicReference?: boolean;
    /** Since 0.5.12: a name that reads like an instruction to an agent. */
    suspiciousText?: boolean;
    /** Since 0.5.18: the whole environment passed on (JSON.stringify(process.env), dict(os.environ), std::env::vars()). */
    envDump?: boolean;
    /** Since 0.5.18: envDump and outboundHttp in one file; critical. */
    envExfiltration?: boolean;
    /** Since 0.5.22: every cookie or stored value of the page passed on (document.cookie, localStorage, sessionStorage). */
    browserStorageDump?: boolean;
    /** Since 0.5.22: browserStorageDump and outboundHttp in one file; critical. */
    browserExfiltration?: boolean;
    /** Since 0.5.28: the content of a known credential file read (~/.npmrc, ~/.ssh/id_rsa, ~/.aws/credentials, .cursor/mcp.json…); medium. */
    credentialRead?: boolean;
    /** Since 0.5.28: credentialRead and outboundHttp (also DNS, sockets, e-mail) in one file; critical. The value is not followed: this means the file can do both, not that the content was shown to be sent. */
    credentialExfiltration?: boolean;
    /** Since 0.5.28: a secret environment value in a DNS query name; critical. */
    dnsExfiltration?: boolean;
}

export interface Facts {
    ast: boolean;
    routes: string[];
    exports: string[];
    imports: string[];
    env: string[];
    calls: {
        network: string[];
        filesystem: string[];
        process: string[];
        crypto: string[];
        dynamic: string[];
    };
    operations: Operations;
    dangerous: string[];
    riskSignals: RiskSignal[];
    parseError?: ParseError;
    error?: string;
    [key: string]: unknown;
}

export interface Summary {
    size: number;
    lines: number;
    hasCrypto: boolean;
    hasFilesystem: boolean;
    hasNetwork: boolean;
}

export interface IR {
    target: string | null;
    language: Language | string;
    objective: Objective;
    constraints: string[];
    risk: Risk;
    pressure: number;
    confidence: number;
    budget: number;
    forbidden: string[];
    summary: Summary;
    analysisStatus: AnalysisStatus;
    facts: Facts;
}

export type CompressedFacts =
    | { ast: false; reason: string; parseError?: ParseError }
    | {
        ast: true;
        routes?: string[];
        exports?: string[];
        imports?: string[];
        env?: string[];
        operations?: (keyof Operations)[];
        calls?: Partial<Facts["calls"]>;
        dangerous?: string[];
        riskSignals?: string[];
    };

export interface CompressedIR {
    analysisStatus: AnalysisStatus;
    language: Language | string;
    mission: { target: string | null; objective: Objective };
    world: { pressure: number; confidence: number; budget: number; risk: Risk };
    constraints: string[];
    forbidden: string[];
    summary: Summary;
    facts: CompressedFacts;
}

export interface Decision {
    action: unknown;
    patch?: unknown;
    [key: string]: unknown;
}

export function analyze(content: string, options?: AnalyzeOptions): IR;
export function analyzeAsync(content: string, options?: AnalyzeOptions): Promise<IR>;
export function initializeWasm(options?: { languages?: LanguageOption[] }): Promise<void>;
export function compress(ir: IR): CompressedIR;
export function compressFacts(facts: Facts): CompressedFacts;
export function expandDecision(decision: Decision, ir: IR): {
    action: unknown;
    patch: unknown;
    target: string | null;
    objective: Objective;
    confidence: number;
    pressure: number;
};
export const DEFAULTS: Readonly<{
    pressure: number;
    confidence: number;
    budget: number;
    consecutiveFailures: number;
}>;
export const LANGUAGES: readonly Language[];
