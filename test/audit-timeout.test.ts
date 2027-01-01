import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { auditRedirects } from "../src/index.js";

// A request that never answers, so that only the time limit can end it.
const signals: AbortSignal[] = [];
vi.mock("undici", async (original) => ({
  ...(await original<typeof import("undici")>()),
  fetch: (_url: URL, init: { signal: AbortSignal }) => {
    signals.push(init.signal);
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason));
    });
  },
}));

beforeEach(() => {
  signals.length = 0;
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
});
afterEach(() => vi.useRealTimers());

it("gives a hop the whole timeoutMs when it is longer than the default of safeFetch", async () => {
  const audit = auditRedirects("https://slow.test/", { timeoutMs: 15_000 });
  await vi.advanceTimersByTimeAsync(14_000);
  expect(signals.map((signal) => signal.aborted)).toEqual([false]);
  await vi.advanceTimersByTimeAsync(1_000);
  expect(await audit).toMatchObject({ result: "timeout", status: null });
});
