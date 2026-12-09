import { describe, expect, it } from "vitest";

import { assertDirectLoopback, ProxySetupError } from "../src/guard.js";

const check = (env: NodeJS.ProcessEnv, config: unknown = {}): void => assertDirectLoopback(env, config, "aptos");

describe("environment proxy", () => {
  it("accepts a setup with no proxy", () => {
    expect(() => check({})).not.toThrow();
  });

  it("refuses an HTTP proxy that would also carry loopback requests", () => {
    expect(() => check({ HTTP_PROXY: "http://proxy.example:3128" })).toThrow(ProxySetupError);
    expect(() => check({ http_proxy: "http://proxy.example:3128" })).toThrow("Add 127.0.0.1 to NO_PROXY");
  });

  it("names the proxy variable without including its credentials in the error", () => {
    const checkProxy = () => check({ http_proxy: "http://test-user:test-password@proxy.example:3128" });
    expect(checkProxy).toThrow("http_proxy is set");
    expect(checkProxy).not.toThrow(/test-user|test-password/);
  });

  it("refuses ALL_PROXY too, although OpenClaw reads it only in some paths", () => {
    expect(() => check({ ALL_PROXY: "socks5://proxy.example:1080" })).toThrow(ProxySetupError);
  });

  it("accepts an HTTPS-only proxy: the relay URL is plain HTTP", () => {
    expect(() => check({ HTTPS_PROXY: "http://proxy.example:3128" })).not.toThrow();
  });

  it.each(["127.0.0.1", "localhost,127.0.0.1", "localhost 127.0.0.1", "127.0.0.0/8", "127.*", "*"])("accepts NO_PROXY=%s", (noProxy) => {
    expect(() => check({ HTTP_PROXY: "http://proxy.example:3128", NO_PROXY: noProxy })).not.toThrow();
  });

  it.each(["localhost", "127.0.0.1:8080", "10.0.0.0/8", "", " *", "* ", "localhost,*"])("refuses NO_PROXY=%j, which does not cover 127.0.0.1 on every port", (noProxy) => {
    expect(() => check({ HTTP_PROXY: "http://proxy.example:3128", NO_PROXY: noProxy })).toThrow(ProxySetupError);
  });

  it("reads the variables as OpenClaw does: a lower-case one, even empty, hides the upper-case one", () => {
    expect(() => check({ http_proxy: "", HTTP_PROXY: "http://proxy.example:3128" })).not.toThrow();
    expect(() => check({ HTTP_PROXY: "http://proxy.example:3128", no_proxy: "", NO_PROXY: "127.0.0.1" })).toThrow(ProxySetupError);
  });
});

describe("OpenClaw proxy settings", () => {
  it("refuses the managed proxy from the environment or the config", () => {
    expect(() => check({ OPENCLAW_PROXY_URL: "http://proxy.example:3128" })).toThrow("managed proxy");
    expect(() => check({}, { proxy: { proxyUrl: "http://proxy.example:3128" } })).toThrow("managed proxy");
  });

  it("accepts a stored managed proxy that is turned off", () => {
    expect(() => check({}, { proxy: { proxyUrl: "http://proxy.example:3128", enabled: false } })).not.toThrow();
  });

  it("refuses a proxy in the provider's request settings", () => {
    const config = { models: { providers: { aptos: { request: { proxy: { mode: "env-proxy" } } } } } };
    expect(() => check({}, config)).toThrow("models.providers.aptos.request.proxy");
  });

  it("ignores the request settings of other providers", () => {
    const config = { models: { providers: { other: { request: { proxy: { mode: "env-proxy" } } } } } };
    expect(() => check({}, config)).not.toThrow();
  });
});
