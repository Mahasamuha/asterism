import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Response } from "express";
import { logger } from "./logger.js";
import { renderMessage } from "./pages.js";

const res = () => {
  const r = { status: vi.fn(() => r), render: vi.fn() };
  return r;
};

describe("renderMessage", () => {
  const warn = vi.spyOn(logger, "warn");
  beforeEach(() => warn.mockClear());

  it("logs one warning with the status and heading, and never the text, for an error page", () => {
    const r = res();
    renderMessage(r as unknown as Response, 400, { status: "error", heading: "Authorization failed", text: "client_id https://user-input.example" });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]).toEqual([{ httpStatus: 400, heading: "Authorization failed" }, "Error page shown"]);
    expect(JSON.stringify(warn.mock.calls)).not.toContain("user-input");
    expect(r.status).toHaveBeenCalledWith(400);
    expect(r.render).toHaveBeenCalledWith("message", expect.objectContaining({ status: "error" }));
  });

  it.each(["info", "success", "warning"] as const)("logs nothing for a %s page", (status) => {
    renderMessage(res() as unknown as Response, 200, { status, heading: "h", text: "t" });
    expect(warn).not.toHaveBeenCalled();
  });
});
