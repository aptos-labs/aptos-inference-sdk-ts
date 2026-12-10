import { createHmac } from "node:crypto";

import { expect, it } from "vitest";

import { answerModelProbe } from "../src/service-probe.js";

it("authenticates a model-list probe only for its listener and its validity window", () => {
  const port = 3301;
  const token = "test-service-token";
  const challengeAt = (time: number) => {
    const challenge = `${time}.0123456789abcdef0123456789abcdef`;
    const sign = (direction: string) => createHmac("sha256", token).update(`aptos-proxy/models/${direction}/${port}/${challenge}`).digest("hex");
    return { request: `${challenge}.${sign("request")}`, reply: sign("response") };
  };

  const { request, reply } = challengeAt(Date.now());
  expect(answerModelProbe(request, port, token)).toBe(reply);
  expect(() => answerModelProbe(request, port + 1, token)).toThrow("invalid service probe");
  expect(() => answerModelProbe(request, port, "different-token")).toThrow("invalid service probe");
  expect(() => answerModelProbe(challengeAt(Date.now() - 60_000).request, port, token)).toThrow("invalid service probe");
});
