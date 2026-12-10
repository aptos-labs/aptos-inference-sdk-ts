import { describe, expect, it, vi } from "vitest";

import { LaunchError, planLaunch, TOKEN_VARIABLE } from "../src/launch.js";

const base = {
  origin: "http://127.0.0.1:49152",
  token: "session-token",
  model: "glm-5.3",
  args: ["-p", "hello"],
  directory: "/private/session",
  env: {
    PATH: "/usr/bin",
    APTOS_INFERENCE_API_KEY: "router-key",
    ANTHROPIC_API_KEY: "anthropic-key",
    ANTHROPIC_AUTH_TOKEN: "gateway-token",
    CLAUDE_CODE_USE_FOUNDRY: "1",
    CLAUDE_CODE_USE_GATEWAY: "1",
    CLAUDE_CODE_USE_POWERSHELL_TOOL: "1",
    ANTHROPIC_FOUNDRY_RESOURCE: "resource",
    CLAUDE_CODE_ENTRYPOINT: "claude-desktop",
    CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH: "1",
  },
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

describe("planLaunch", () => {
  it("filters Windows credential names regardless of their spelling", () => {
    vi.stubGlobal("process", Object.create(process, { platform: { value: "win32" } }));
    try {
      const env = { aptos_Inference_Api_Key: "router-key", anthropic_auth_token: "old-token", Path: "tool-path" };
      for (const tool of ["claude", "codex"] as const) {
        const plan = planLaunch(tool, { ...base, env });
        expect(plan.env).not.toHaveProperty("aptos_Inference_Api_Key");
        expect(plan.env).not.toHaveProperty("anthropic_auth_token");
        expect(plan.env.Path).toBe("tool-path");
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("points Claude Code at the proxy and keeps the API key away from it", () => {
    const plan = planLaunch("claude", base);
    expect(plan.command).toBe("claude");
    const variables = {
      ANTHROPIC_BASE_URL: "http://127.0.0.1:49152",
      ANTHROPIC_AUTH_TOKEN: "session-token",
      ANTHROPIC_MODEL: "glm-5.3",
      ANTHROPIC_DEFAULT_HAIKU_MODEL: "glm-5.3",
      CLAUDE_CODE_SUBAGENT_MODEL: "glm-5.3",
      CLAUDE_CODE_USE_BEDROCK: "0",
      CLAUDE_CODE_USE_VERTEX: "0",
      CLAUDE_CODE_USE_FOUNDRY: "0",
      CLAUDE_CODE_USE_ANTHROPIC_AWS: "0",
      CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD: "0",
      CLAUDE_CODE_USE_MANTLE: "0",
      CLAUDE_CODE_USE_GATEWAY: "0",
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS: "1",
      CLAUDE_CODE_ATTRIBUTION_HEADER: "0",
    };
    // Every provider switch is off, and other Claude Code flags of the user stay.
    expect(plan.env).toMatchObject({ PATH: "/usr/bin", CLAUDE_CODE_USE_POWERSHELL_TOOL: "1", ...variables });
    // The tool and the commands it runs must not see the router API key or another credential.
    expect(plan.env).not.toHaveProperty("APTOS_INFERENCE_API_KEY");
    expect(plan.env).not.toHaveProperty("ANTHROPIC_API_KEY");
    // A Claude host's markers make Claude Code send the host's credential in place of the token.
    expect(plan.env).not.toHaveProperty("CLAUDE_CODE_ENTRYPOINT");
    expect(plan.env).not.toHaveProperty("CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH");
    expect(JSON.stringify(plan)).not.toContain("router-key");
    expect(JSON.stringify(plan)).not.toContain("gateway-token");

    // A settings file of the user wins over the environment, so the same variables go in a
    // settings file that wins over the user's files.
    expect(plan.args.slice(0, 5)).toEqual(["--settings", "/private/session/settings.json", "--model", "glm-5.3", "--session-id"]);
    expect(plan.args.slice(6)).toEqual(["-p", "hello"]);
    // launch chooses the session id, so that it can print a resume command that uses the proxy.
    const id = plan.args[5] ?? "";
    expect(id).toMatch(UUID);
    expect(plan.resume).toEqual(["--resume", id]);
    expect(plan.files).toHaveLength(1);
    expect(plan.files[0]?.path).toBe("/private/session/settings.json");
    const settings = JSON.parse(plan.files[0]?.content ?? "") as { env: Record<string, string> };
    expect(settings.env).toMatchObject(variables);
    // Arguments show in the process list, so the token is in the file and the environment only.
    expect(plan.args.join(" ")).not.toContain("session-token");
  });

  it("keeps a model that the caller selects for Claude Code", () => {
    expect(planLaunch("claude", { ...base, args: ["--model", "other-model"] }).args.slice(4)).toEqual(["--model", "other-model"]);
    expect(planLaunch("claude", { ...base, args: ["--model=other-model"] }).args.slice(4)).toEqual(["--model=other-model"]);
  });

  it("resumes with the model that the caller selects for the tool", () => {
    const id = "0d6f7a43-2b7e-4c1a-9b55-3f0a6c2d8e11";
    const resume = (tool: "claude" | "codex", args: string[]) => planLaunch(tool, { ...base, args }).resume;
    expect(resume("claude", ["--model", "other-model", "--resume", id])).toEqual(["--model", "other-model", "--resume", id]);
    expect(resume("claude", ["--model=other-model", "-c"])).toEqual(["--model", "other-model", "--resume"]);
    expect(resume("codex", ["--model=other-model"])).toEqual(["--model", "other-model", "resume"]);
    expect(resume("codex", ["exec", "-m", "other-model", "hello"])).toEqual(["--model", "other-model", "resume", "--include-non-interactive"]);
  });

  it("keeps the tool's requests to the proxy off the user's HTTP proxy", () => {
    const proxied = { HTTP_PROXY: "http://proxy.example:8080", HTTPS_PROXY: "http://proxy.example:8080", ALL_PROXY: "socks5://proxy.example:1080" };
    const noProxy = (tool: "claude" | "codex", env: NodeJS.ProcessEnv) => {
      const plan = planLaunch(tool, { ...base, env: { ...base.env, ...proxied, ...env } });
      expect(plan.env).toMatchObject(proxied);
      const settings = plan.files.map((file) => (JSON.parse(file.content) as { env: NodeJS.ProcessEnv }).env);
      // Some tools read one spelling and some the other, so both have the same value.
      const values = [plan.env, ...settings].flatMap(({ NO_PROXY, no_proxy }) => [NO_PROXY, no_proxy]);
      expect(values).toHaveLength(tool === "claude" ? 4 : 2);
      expect(new Set(values).size).toBe(1);
      return values[0];
    };
    for (const tool of ["claude", "codex"] as const) {
      expect(noProxy(tool, {})).toBe("127.0.0.1,localhost");
      expect(noProxy(tool, { NO_PROXY: "git.example, .corp.example" })).toBe("git.example,.corp.example,127.0.0.1,localhost");
      expect(noProxy(tool, { NO_PROXY: "git.example", no_proxy: "localhost git.example .corp.example" })).toBe("git.example,localhost,.corp.example,127.0.0.1");
      // The user's own value already exempts every host.
      expect(noProxy(tool, { no_proxy: "*" })).toBe("*");
    }
  });

  it("refuses a second --settings for Claude Code", () => {
    expect(() => planLaunch("claude", { ...base, args: ["--settings", "{}"] })).toThrow(LaunchError);
    expect(() => planLaunch("claude", { ...base, args: ["--settings=mine.json"] })).toThrow(LaunchError);
  });

  it("refuses a background Claude Code session, which would outlive the proxy", () => {
    expect(() => planLaunch("claude", { ...base, args: ["--bg", "fix it"] })).toThrow(LaunchError);
    expect(() => planLaunch("claude", { ...base, args: ["--background"] })).toThrow(LaunchError);
  });

  it("resumes the session that Claude Code ran", () => {
    const session = (args: string[]) => {
      const plan = planLaunch("claude", { ...base, args });
      return { added: plan.args.includes("--session-id") && !args.includes("--session-id"), resume: plan.resume };
    };
    const id = "0d6f7a43-2b7e-4c1a-9b55-3f0a6c2d8e11";
    expect(session(["--session-id", id])).toEqual({ added: false, resume: ["--resume", id] });
    expect(session([`--session-id=${id}`])).toEqual({ added: false, resume: ["--resume", id] });
    expect(session(["--resume", id])).toEqual({ added: false, resume: ["--resume", id] });
    expect(session(["-r", "my-session", "-p", "hello"])).toEqual({ added: false, resume: ["--resume", "my-session"] });
    // Claude Code chooses the id: the bare flag lists the sessions.
    expect(session(["--resume", id, "--fork-session"])).toEqual({ added: false, resume: ["--resume"] });
    expect(session(["--resume"])).toEqual({ added: false, resume: ["--resume"] });
    expect(session(["-r", "--verbose"])).toEqual({ added: false, resume: ["--resume"] });
    expect(session(["--continue"])).toEqual({ added: false, resume: ["--resume"] });
    expect(session(["-c"])).toEqual({ added: false, resume: ["--resume"] });
    // A session that Claude Code does not save cannot be resumed.
    expect(session(["--no-session-persistence", "-p", "hello"])).toEqual({ added: false, resume: undefined });
  });

  it("rejects Codex arguments that replace the launch provider or hand off the session", () => {
    for (const args of [
      ["-c", "model_provider=other"], ["exec", "--config", '  model_provider = "other"'], ["--config=model_provider=other"],
      ["-cmodel_providers.aptos.base_url=https://other.example"], ["-c=model_providers.aptos={name='other'}"],
      ["--config", "model_providers={}"], ["resume", "--remote=ws://other.example"], ["--remote", "unix://"],
      ["--remote-auth-token-env", "OTHER_TOKEN"], ["exec", "--oss"], ["--local-provider=ollama"],
      ["--profile", "personal", "cloud", "exec"], ["cloud-tasks"], ["--strict-config", "app"], ["queue", "--thread", "work"], ["agents"],
      ["debug", "app-server", "send-message-v2", "hello"],
      ["debug", "--config", "model_reasoning_effort=low", "app-server", "--enable", "shell_tool", "send-message-v2", "hello"],
    ]) {
      expect(() => planLaunch("codex", { ...base, args }), JSON.stringify(args)).toThrow(LaunchError);
    }
  });

  it("preserves unrelated Codex config, option values, and literal prompts", () => {
    for (const args of [
      ["--config", "model_reasoning_effort=low", "-c", 'model_provider="aptos"', "exec", "cloud"],
      ["-cmodel_providers.other.name=other", "review", "queue"], ["-m", "cloud", "exec", "app"],
      ["-i", "file.png", "cloud", "--strict-config"], ["resume", "cloud-tasks"],
      ["exec", "--", "--remote"], ["--", "-cmodel_provider=example"], ["--", "cloud"], ["exec", "agents"],
      ["debug", "prompt-input", "--", "app-server"], ["debug", "app-server", "help", "send-message-v2"],
      ["debug", "--enable", "app-server", "models", "--bundled"], ["exec", "--", "debug app-server send-message-v2"],
    ]) {
      expect(planLaunch("codex", { ...base, args }).args.slice(-args.length)).toEqual(args);
    }
  });

  it("gives Codex a provider for the proxy", () => {
    const plan = planLaunch("codex", { ...base, args: ["exec", "hello"] });
    expect(plan.command).toBe("codex");
    expect(plan.args).toEqual([
      "-c",
      'model_provider="aptos"',
      "-c",
      `model_providers.aptos={ name = "Aptos confidential inference", base_url = "http://127.0.0.1:49152/v1", env_key = "${TOKEN_VARIABLE}", wire_api = "responses" }`,
      "-c",
      'model="glm-5.3"',
      "exec",
      "hello",
    ]);
    expect(plan.files).toEqual([]);
    // Codex's session list leaves out `codex exec` sessions by default.
    expect(plan.resume).toEqual(["resume", "--include-non-interactive"]);
    expect(planLaunch("codex", { ...base, args: [] }).resume).toEqual(["resume"]);
    // A session that Codex does not save cannot be resumed.
    expect(planLaunch("codex", { ...base, args: ["exec", "--ephemeral", "hello"] }).resume).toBeUndefined();
    expect(plan.env[TOKEN_VARIABLE]).toBe("session-token");
    expect(plan.env).not.toHaveProperty("APTOS_INFERENCE_API_KEY");
    expect(plan.args.join(" ")).not.toContain("session-token");
  });
});
