import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ActivityChart } from "@/components/agentshield/activity-chart";
import { QueryState } from "@/components/agentshield/query-state";
import { fetchDecisionActivity } from "@/lib/agentshield/api";
import { sampleStats } from "@/lib/agentshield/sample-data";
import type { ActivityPoint } from "@/lib/agentshield/types";

const BACKEND = "http://backend.test";

afterEach(() => vi.unstubAllGlobals());

describe("Decision Activity chart", () => {
  it("renders representative sample activity across decision types and time buckets", async () => {
    const data = await fetchDecisionActivity("");

    expect(data).toEqual(sampleStats.activity);
    expect(data.length).toBeGreaterThan(1);
    expect(data.some((point) => point.allow > 0)).toBe(true);
    expect(data.some((point) => point.block > 0)).toBe(true);
    expect(data.some((point) => point.review > 0)).toBe(true);

    const { container } = render(<ActivityChart data={data} />);

    expect(
      screen.getByRole("img", {
        name: `Decision activity over time across ${data.length} time buckets`,
      }),
    ).toBeInTheDocument();
    expect(container.querySelector("svg")).toBeInTheDocument();
    expect(screen.getByText("Allow")).toBeInTheDocument();
    expect(screen.getByText("Block")).toBeInTheDocument();
    expect(screen.getByText("Review")).toBeInTheDocument();
  });

  it("requests and renders the last seven days of activity from the live audit endpoint", async () => {
    const buckets = [
      { start: "2026-12-29T00:00:00Z", allow: 2, block: 3, review: 0 },
      { start: "2026-12-31T00:00:00Z", allow: 2, block: 1, review: 0 },
      { start: "2027-01-01T00:00:00Z", allow: 1, block: 2, review: 0 },
    ];
    const fetchMock = vi.fn<typeof fetch>(
      async (_input, _init) =>
        new Response(JSON.stringify({ interval: "day", timezone: "UTC", buckets }), {
          status: 200,
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const data = await fetchDecisionActivity(BACKEND, "day", 7);

    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0]?.[0]).toBe(`${BACKEND}/audit/activity?interval=day&count=7`);
    expect(data).toEqual([
      { label: "Dec 29", allow: 2, block: 3, review: 0 },
      { label: "Dec 31", allow: 2, block: 1, review: 0 },
      { label: "Jan 1", allow: 1, block: 2, review: 0 },
    ]);

    const { container } = render(<ActivityChart data={data} />);

    expect(
      screen.getByRole("img", { name: "Decision activity over time across 3 time buckets" }),
    ).toBeInTheDocument();
    expect(container.querySelector("svg")).toBeInTheDocument();
    expect(data).not.toEqual(sampleStats.activity);
  });

  it("shows an explicit empty state for an empty live API response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ interval: "hour", timezone: "UTC", buckets: [] }), {
            status: 200,
          }),
      ),
    );

    const data = await fetchDecisionActivity(BACKEND);
    render(<ActivityChart data={data} />);

    expect(screen.getByText("No decision activity in this period.")).toBeInTheDocument();
    expect(
      screen.queryByRole("img", { name: /decision activity over time/i }),
    ).not.toBeInTheDocument();
  });

  it("shows a loading state while activity is pending", () => {
    render(
      <QueryState<ActivityPoint[]> query={{ data: undefined, error: null, refetch: vi.fn() }}>
        {(data) => <ActivityChart data={data} />}
      </QueryState>,
    );

    expect(screen.getByLabelText("Loading")).toHaveAttribute("aria-busy", "true");
  });

  it("shows invalid activity responses instead of silently hiding the panel", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({ interval: "hour", timezone: "UTC", buckets: [{ allow: -1 }] }),
            {
              status: 200,
            },
          ),
      ),
    );
    await expect(fetchDecisionActivity(BACKEND)).rejects.toThrow(
      "did not match the expected contract",
    );

    render(
      <QueryState<ActivityPoint[]>
        query={{
          data: undefined,
          error: new Error("Backend response for /audit/activity was invalid."),
          refetch: vi.fn(),
        }}
      >
        {(data) => <ActivityChart data={data} />}
      </QueryState>,
    );

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Backend response for /audit/activity was invalid.",
    );
  });

  it("shows failed activity requests instead of silently hiding the panel", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Promise.reject(new TypeError("offline"))),
    );
    await expect(fetchDecisionActivity(BACKEND)).rejects.toThrow("Cannot reach");

    render(
      <QueryState<ActivityPoint[]>
        query={{
          data: undefined,
          error: new Error("Cannot reach the AgentShield backend at http://backend.test."),
          refetch: vi.fn(),
        }}
      >
        {(data) => <ActivityChart data={data} />}
      </QueryState>,
    );

    expect(screen.getByRole("alert")).toHaveTextContent("Cannot reach the AgentShield backend");
  });
});
