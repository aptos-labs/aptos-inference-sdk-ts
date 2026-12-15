import { describe, expect, it } from "vitest";

import { SseParser, type SseEvent } from "../src/sse.js";

const stream = ": hi\r\nevent: delta\r\ndata: one\r\ndata:two\r\n\r\nid: 7\nretry: 10\ndata\n\nevent: ping\n\ndata:  pad\r\rdata: [DONE]\n\n";
const events: SseEvent[] = [
  { data: "one\ntwo", event: "delta" },
  { data: "", event: null },
  { data: " pad", event: null },
  { data: "[DONE]", event: null },
];

describe("SseParser", () => {
  it("returns the same events wherever the text is split", () => {
    for (let cut = 0; cut <= stream.length; cut++) {
      const parser = new SseParser();
      expect([...parser.push(stream.slice(0, cut)), ...parser.push(stream.slice(cut))], `cut at ${cut}`).toEqual(events);
    }
    const parser = new SseParser();
    expect([...stream].flatMap((character) => parser.push(character))).toEqual(events);
    expect(parser.finish()).toEqual([]);
  });

  it("ends a line at a CR at once and skips an LF that starts the next text", () => {
    const parser = new SseParser();
    expect(parser.push("data: one\r\r")).toEqual([{ data: "one", event: null }]);
    expect(parser.push("data: a\r")).toEqual([]);
    expect(parser.push("")).toEqual([]);
    expect(parser.push("\ndata: b\r")).toEqual([]);
    expect(parser.push("\n\n")).toEqual([{ data: "a\nb", event: null }]);
  });

  it("keeps an event without its blank line until finish", () => {
    const parser = new SseParser();
    expect(parser.push("event: x\rdata: last\r")).toEqual([]);
    expect(parser.finish()).toEqual([{ data: "last", event: "x" }]);
    expect(parser.finish()).toEqual([]);
    expect(parser.push("data: next\n")).toEqual([]);
    expect(parser.push("\n")).toEqual([{ data: "next", event: null }]);
  });
});
