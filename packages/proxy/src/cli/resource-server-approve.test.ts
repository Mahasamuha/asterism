import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const svc = vi.hoisted(() => ({
  previewResourceServer: vi.fn(),
  approveResourceServer: vi.fn(),
  isResourceServerApproved: vi.fn(),
}));
const rl = vi.hoisted(() => ({ question: vi.fn(), close: vi.fn() }));
vi.mock("../resource-servers/service.js", () => svc);
vi.mock("node:readline/promises", () => ({ createInterface: () => rl }));

import { runApprove } from "./resource-server-approve.js";

const ID = "https://mcp.example.test/mcp";
const cmd = (yes: boolean) => ({ command: "approve" as const, identifier: ID, name: "Example", internal: false, releaseClaims: ["email"], yes });
const preview = {
  ok: true,
  fingerprint: "fp-123",
  linkWarning: "link is on another origin",
  metadata: { resourceName: "Example MCP", scopes: [{ name: "read" }, { name: "write" }], linkUrl: "https://relay.example/link" },
};
const status = { identifier: ID };

let out: string;
let err: string;
const originalTty = process.stdin.isTTY;
const setTty = (v: boolean) => Object.defineProperty(process.stdin, "isTTY", { value: v, configurable: true });

beforeEach(() => {
  vi.resetAllMocks();
  out = "";
  err = "";
  vi.spyOn(console, "log").mockImplementation((...a) => void (out += a.join(" ") + "\n"));
  vi.spyOn(console, "error").mockImplementation((...a) => void (err += a.join(" ") + "\n"));
  svc.isResourceServerApproved.mockResolvedValue(false);
  svc.previewResourceServer.mockResolvedValue(preview);
  svc.approveResourceServer.mockResolvedValue(status);
});
afterEach(() => {
  vi.restoreAllMocks();
  setTty(originalTty);
});

describe("runApprove", () => {
  it("throws before previewing when already approved", async () => {
    svc.isResourceServerApproved.mockResolvedValue(true);
    await expect(runApprove(cmd(true), vi.fn())).rejects.toThrow(/already approved/);
    expect(svc.previewResourceServer).not.toHaveBeenCalled();
    expect(svc.approveResourceServer).not.toHaveBeenCalled();
  });

  it("returns 1 and approves nothing when the preview fails", async () => {
    svc.previewResourceServer.mockResolvedValue({ ok: false, error: "no metadata" });
    expect(await runApprove(cmd(true), vi.fn())).toBe(1);
    expect(err).toContain("no metadata");
    expect(svc.approveResourceServer).not.toHaveBeenCalled();
  });

  it("with --yes prints link_url and the warning and approves the previewed fingerprint", async () => {
    const print = vi.fn();
    expect(await runApprove(cmd(true), print)).toBe(0);
    expect(out).toContain("https://relay.example/link");
    expect(out).toContain("WARNING: link is on another origin");
    expect(svc.approveResourceServer).toHaveBeenCalledWith(
      { identifier: ID, displayName: "Example", internal: false, releaseClaims: ["email"], fingerprint: "fp-123" },
      "cli"
    );
    expect(print).toHaveBeenCalledWith(status);
    expect(rl.question).not.toHaveBeenCalled();
  });

  it("refuses without a terminal unless --yes is passed", async () => {
    setTty(false);
    await expect(runApprove(cmd(false), vi.fn())).rejects.toThrow(/--yes/);
    expect(svc.approveResourceServer).not.toHaveBeenCalled();
  });

  it("returns 1 and approves nothing when the prompt is answered n", async () => {
    setTty(true);
    rl.question.mockResolvedValue("n");
    expect(await runApprove(cmd(false), vi.fn())).toBe(1);
    expect(out).toContain("Not approved.");
    expect(rl.close).toHaveBeenCalled();
    expect(svc.approveResourceServer).not.toHaveBeenCalled();
  });

  it("approves when the prompt is answered y", async () => {
    setTty(true);
    rl.question.mockResolvedValue(" Y\n");
    expect(await runApprove(cmd(false), vi.fn())).toBe(0);
    expect(rl.question).toHaveBeenCalledWith(expect.stringContaining("[y/N]"));
    expect(svc.approveResourceServer).toHaveBeenCalledWith(expect.objectContaining({ fingerprint: "fp-123" }), "cli");
  });
});
