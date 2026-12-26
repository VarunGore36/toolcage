"""toolcage Python client: stdio MCP + CLI wrapper (no secrets cross)."""
import json, subprocess

TOOLS = ["run_command", "read_file", "write_file", "http_fetch"]

class Toolcage:
    def __init__(
        self,
        policy,
        audit,
        bin="./target/debug/toolcage-cli",
        tier="tier0",
        workspace=None,
        token=None,
        key_hex=None,
        unsafe_no_isolation=False,
    ):
        self.policy = policy
        self.audit = audit
        self.bin = bin
        self.tier = tier
        self.workspace = workspace
        self.token = token
        self.key_hex = key_hex
        self.unsafe_no_isolation = unsafe_no_isolation

    def _build_argv(self, name, args):
        argv = [
            self.bin,
            "mcp",
            "call",
            "--tier",
            self.tier,
            "--policy",
            self.policy,
            "--audit",
            self.audit,
            "--name",
            name,
            "--args-json",
            json.dumps(args),
        ]
        if self.workspace is not None:
            argv.extend(["--workspace", self.workspace])
        if self.token is not None:
            argv.extend(["--token", self.token])
        if self.key_hex is not None:
            argv.extend(["--key-hex", self.key_hex])
        if self.unsafe_no_isolation:
            argv.append("--unsafe-no-isolation")
        return argv

    def call(self, name, args):
        if name not in TOOLS:
            raise ValueError(f"unknown tool {name}")  # not assert: -O strips asserts
        r = subprocess.run(self._build_argv(name, args), capture_output=True, text=True)
        if r.returncode != 0:
            raise PermissionError(r.stderr.strip() or "denied")
        return json.loads(r.stdout)

    def run(self, argv):
        return self.call("run_command", {"argv": argv})

    def fetch(self, host, method="GET", path="/"):
        return self.call("http_fetch", {"host": host, "method": method, "path": path})
