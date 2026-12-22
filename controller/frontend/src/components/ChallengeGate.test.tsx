// @vitest-environment jsdom
import { act, createRef } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ChallengeGate, type ChallengeGateHandle } from "./ChallengeGate";
import { DownloadTest } from "./DownloadTest";
import { IperfSession } from "./IperfSession";
import type { PublicNode } from "@/lib/api";

let host: HTMLDivElement;
let root: Root;
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  host = document.createElement("div");
  document.body.appendChild(host);
  root = createRoot(host);
});
afterEach(() => {
  act(() => root.unmount());
  host.remove();
  delete window.grecaptcha;
  delete window.hcaptcha;
  vi.unstubAllGlobals();
});

it("resets reCAPTCHA widget zero and ignores late callbacks after a provider change", async () => {
  const onToken = vi.fn();
  const ref = createRef<ChallengeGateHandle>();
  let google!: Parameters<NonNullable<Window["grecaptcha"]>["render"]>[1];
  const reset = vi.fn();
  window.grecaptcha = { render: (_, opts) => { google = opts; return 0; }, reset };
  await act(async () => root.render(<ChallengeGate ref={ref} provider="recaptcha" siteKey="g" onToken={onToken} />));
  expect(google.sitekey).toBe("g");
  act(() => google.callback("first"));
  expect(onToken).toHaveBeenLastCalledWith("first");
  act(() => ref.current?.reset());
  expect(reset).toHaveBeenCalledWith(0);
  window.hcaptcha = { render: (_, opts) => { opts.callback("second"); return "h"; }, reset, remove: vi.fn() };
  await act(async () => root.render(<ChallengeGate ref={ref} provider="hcaptcha" siteKey="h" onToken={onToken} />));
  act(() => google.callback("late"));
  expect(onToken).toHaveBeenLastCalledWith("second");
  act(() => root.render(null));
  expect(window.hcaptcha.remove).toHaveBeenCalledWith("h");
});

const node = { id: "edge", domain: "lg.example.org", has_ipv4: true, has_ipv6: true } as PublicNode;
it.each([
  [DownloadTest, "Generate Link", "/api/token/download"],
  [IperfSession, "Start iPerf3", "/api/iperf/session"],
] as const)("starts %s without a widget only if verification is optional", async (Component, label, endpoint) => {
  const send = vi.fn(async (_url: string) => Response.json({ error: "test" }, { status: 503 }));
  vi.stubGlobal("fetch", send);
  const start = async () => {
    const button = Array.from(host.querySelectorAll("button")).find(b => b.textContent?.includes(label))!;
    await act(async () => button.click());
  };
  await act(async () => root.render(<Component node={node} challengeRequired challengeSiteKey="" />));
  await start();
  expect(send).not.toHaveBeenCalled();
  expect(host.textContent).toContain("Challenge unavailable");
  await act(async () => root.render(<Component key="optional" node={node} challengeRequired={false} challengeSiteKey="" />));
  await start();
  expect(send).toHaveBeenCalledTimes(1);
  expect(send.mock.calls[0][0]).toBe(endpoint);
});
