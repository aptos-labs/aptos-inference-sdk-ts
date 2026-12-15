export interface SseEvent {
  data: string;
  event: string | null;
}

/** Splits server-sent event text into events. Decode the bytes before `push`, in streaming mode. */
export class SseParser {
  private pending = "";
  private afterCarriageReturn = false;
  private data: string[] = [];
  private event: string | null = null;

  /** Returns the events that `text` completes. A blank line completes an event. */
  push(text: string): SseEvent[] {
    const events: SseEvent[] = [];
    const buffer = this.pending + text;
    let start = this.afterCarriageReturn && text.startsWith("\n") ? 1 : 0;
    if (text !== "") this.afterCarriageReturn = text.endsWith("\r");
    const lineEnd = /\r\n?|\n/g;
    lineEnd.lastIndex = start + this.pending.length;
    for (let match = lineEnd.exec(buffer); match !== null; match = lineEnd.exec(buffer)) {
      this.line(buffer.slice(start, match.index), events);
      start = lineEnd.lastIndex;
    }
    this.pending = buffer.slice(start);
    return events;
  }

  /** Call at the end of the stream. Returns the event that a blank line would complete, and resets the parser. */
  finish(): SseEvent[] {
    return this.push("\n\n");
  }

  private line(line: string, events: SseEvent[]): void {
    if (line === "") {
      if (this.data.length > 0) events.push({ data: this.data.join("\n"), event: this.event });
      this.data = [];
      this.event = null;
      return;
    }
    const colon = line.indexOf(":");
    if (colon === 0) return;
    const field = colon < 0 ? line : line.slice(0, colon);
    const value = colon < 0 ? "" : line.slice(line.startsWith(" ", colon + 1) ? colon + 2 : colon + 1);
    if (field === "data") this.data.push(value);
    else if (field === "event") this.event = value;
  }
}
