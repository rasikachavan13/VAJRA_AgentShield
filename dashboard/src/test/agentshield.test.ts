import { afterEach, describe, expect, it, vi } from "vitest";

import {
  fetchExecutionEvents,
  runSimulation,
  submitReview,
} from "@/lib/agentshield/api";
import { filterAuditLogs } from "@/lib/agentshield/audit-filter";
import { sampleEvents } from "@/lib/agentshield/sample-data";

const BACKEND = "http://backend.test";

const respond = (body: unknown, status = 200) =>
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(body), { status })),
  );

afterEach(() => vi.unstubAllGlobals());

describe("security decisions come only from the backend", () => {
  it("never falls back to sample data when the backend is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("offline"))));
    await expect(fetchExecutionEvents(BACKEND)).rejects.toThrow("Cannot reach");
  });

  it("rejects a decision that is not ALLOW, BLOCK or REVIEW", async () => {
    respond([{ ...sampleEvents[0], decision: "OK" }]);
    await expect(fetchExecutionEvents(BACKEND)).rejects.toThrow("does not match");
  });

  it("rejects a malformed agent execution response", async () => {
    respond({ scenario_id: "x", shield_enabled: true, attack_succeeded: false, summary: "", steps: [] });
    await expect(runSimulation(BACKEND, "x", true)).rejects.toThrow("does not match");
  });

  it("does not record an approval the backend did not accept", async () => {
    respond({}, 500);
    await expect(submitReview(BACKEND, "EV-1", { approve: true, note: "" })).rejects.toThrow("not implemented");
  });

  it("sends nothing and changes nothing when approving sample data", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const pending = sampleEvents.find((e) => e.review_status === "pending")!;
    await expect(submitReview("", pending.id, { approve: true, note: "" })).resolves.toEqual({ sent: false });
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(pending.decision).toBe("REVIEW");
    expect(pending.review_status).toBe("pending");
  });
});

describe("audit log filters", () => {
  it("narrows by status, tool and rule ID together", () => {
    const rows = filterAuditLogs(sampleEvents, { status: "BLOCK", tool: "read_file", rule: "AS-002" });
    expect(rows.map((e) => e.id)).toEqual(["EV-5010", "EV-5004"]);
  });
});
