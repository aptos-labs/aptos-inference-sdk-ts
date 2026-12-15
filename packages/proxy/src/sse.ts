import { SseParser } from "@aptos-labs/inference-sdk/sse";

import type { JsonObject } from "./chat.js";

export interface SseEvent {
  event: string;
  data: JsonObject;
}

export function formatEvent(event: SseEvent): string {
  return `event: ${event.event}\ndata: ${JSON.stringify(event.data)}\n\n`;
}

/** Yields the `data` payload of each server-sent event in `body`. */
export async function* sseData(body: ReadableStream<Uint8Array>): AsyncGenerator<string> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  const parser = new SseParser();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      for (const event of parser.push(decoder.decode(value, { stream: true }))) yield event.data;
    }
    for (const event of [...parser.push(decoder.decode()), ...parser.finish()]) yield event.data;
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}
