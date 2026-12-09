import type { ChatUsage } from "./chat.js";

interface ModelTotals {
  requests: number;
  promptTokens: number;
  cachedTokens: number;
  completionTokens: number;
}

/** Token counts per model for the requests the proxy translated. It keeps counts only, never content. */
export class UsageTally {
  private readonly models = new Map<string, ModelTotals>();
  /** Model requests dispatched to the upstream, including ones the caller later cancels. */
  dispatched = 0;
  /** Requests that the proxy refused because their credential was missing or wrong. */
  refused = 0;
  /** Requests that ended with an error of the router or the proxy. They are not in the token counts. */
  failed = 0;
  /** The error of the last failed request. It has no text of the router, which can quote the request. */
  lastFailure: string | undefined;

  fail(error: string): void {
    this.failed += 1;
    this.lastFailure = error;
  }

  add(model: string, usage: ChatUsage): void {
    const totals = this.models.get(model) ?? { requests: 0, promptTokens: 0, cachedTokens: 0, completionTokens: 0 };
    totals.requests += 1;
    totals.promptTokens += usage.promptTokens;
    totals.cachedTokens += usage.cachedTokens;
    totals.completionTokens += usage.completionTokens;
    this.models.set(model, totals);
  }

  get requests(): number {
    let total = 0;
    for (const totals of this.models.values()) total += totals.requests;
    return total;
  }

  /** One line per model. */
  summary(): string[] {
    const format = new Intl.NumberFormat("en-US");
    return [...this.models].map(
      ([model, totals]) =>
        `${model}: ${format.format(totals.requests)} requests, ` +
        `${format.format(totals.promptTokens)} input tokens (${format.format(totals.cachedTokens)} cached), ` +
        `${format.format(totals.completionTokens)} output tokens`,
    );
  }
}
