// toolcage TypeScript client: stdio MCP + CLI wrapper.
//
// Erasable-only syntax on purpose: it runs under Node's native .ts type
// stripping and Deno as well as a full tsc build (constructor parameter
// properties would need a transform and break the first two).
import { execFileSync } from "child_process";

export const TOOLS = ["run_command", "read_file", "write_file", "http_fetch"] as const;
export type Tool = typeof TOOLS[number];

export interface ToolcageOptions {
  tier?: string;
  workspace?: string;
  token?: string;
  keyHex?: string;
  unsafeNoIsolation?: boolean;
}

export class Toolcage {
  private policy: string;
  private audit: string;
  private bin: string;
  private tier: string;
  private workspace: string | undefined;
  private token: string | undefined;
  private keyHex: string | undefined;
  private unsafeNoIsolation: boolean;
  constructor(
    policy: string,
    audit: string,
    bin = "./target/debug/toolcage-cli",
    options?: ToolcageOptions,
  ) {
    this.policy = policy;
    this.audit = audit;
    this.bin = bin;
    this.tier = options?.tier ?? "tier0";
    this.workspace = options?.workspace;
    this.token = options?.token;
    this.keyHex = options?.keyHex;
    this.unsafeNoIsolation = options?.unsafeNoIsolation ?? false;
  }
  buildArgs(name: Tool, args: unknown): string[] {
    const argv = [
      "mcp",
      "call",
      "--tier",
      this.tier,
      "--policy",
      this.policy,
      "--audit",
      this.audit,
      "--name",
      name,
      "--args-json",
      JSON.stringify(args),
    ];
    if (this.workspace !== undefined) {
      argv.push("--workspace", this.workspace);
    }
    if (this.token !== undefined) {
      argv.push("--token", this.token);
    }
    if (this.keyHex !== undefined) {
      argv.push("--key-hex", this.keyHex);
    }
    if (this.unsafeNoIsolation) {
      argv.push("--unsafe-no-isolation");
    }
    return argv;
  }
  call(name: Tool, args: unknown): unknown {
    if (!TOOLS.includes(name)) {
      throw new Error(`unknown tool ${name}`);
    }
    try {
      const out = execFileSync(this.bin, this.buildArgs(name, args), { encoding: "utf8" });
      return JSON.parse(out);
    } catch (e: any) {
      throw new Error(`denied: ${e.stderr ?? e.message}`);
    }
  }
  run(argv: string[]) { return this.call("run_command", { argv }); }
  fetch(host: string, method = "GET", path = "/") { return this.call("http_fetch", { host, method, path }); }
}
