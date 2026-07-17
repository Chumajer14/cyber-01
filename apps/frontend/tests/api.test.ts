import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch, setToken } from "@/lib/api";

describe("apiFetch", () => {
  beforeEach(() => {
    window.localStorage.clear();
    vi.restoreAllMocks();
  });

  it("renews an expired access token and retries the request once", async () => {
    setToken("expired-access-token");
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("", { status: 401 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "renewed-access-token" }), {
          status: 200,
          headers: { "content-type": "application/json" }
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ assets_total: 10 }), {
          status: 200,
          headers: { "content-type": "application/json" }
        })
      );

    const result = await apiFetch<{ assets_total: number }>("/dashboard");

    expect(result.assets_total).toBe(10);
    expect(window.localStorage.getItem("sentinelpyme_token")).toBe("renewed-access-token");
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(fetchMock.mock.calls[1][0]).toContain("/auth/refresh");
  });
});
