import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from "react";

const scripts = {
  turnstile: "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit",
  recaptcha: "https://www.google.com/recaptcha/api.js?render=explicit",
  hcaptcha: "https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off",
};
export type ChallengeProvider = keyof typeof scripts;
type WidgetID = string | number;
interface Widget {
  render(element: HTMLElement, options: {
    sitekey: string;
    theme: "light" | "dark";
    callback: (token: string) => void;
    "expired-callback": () => void;
    "error-callback": () => void;
  }): WidgetID;
  reset(id: WidgetID): void;
  remove?(id: WidgetID): void;
}
declare global {
  interface Window {
    turnstile?: Widget;
    grecaptcha?: Widget;
    hcaptcha?: Widget;
  }
}
export interface ChallengeGateHandle { reset: () => void }
interface Props {
  provider?: ChallengeProvider;
  siteKey: string;
  onToken: (token: string) => void;
}

const loads = new Map<ChallengeProvider, Promise<Widget>>();
function load(provider: ChallengeProvider) {
  const widget = () => provider === "recaptcha" ? window.grecaptcha : window[provider];
  const pending = loads.get(provider);
  if (pending) return pending;
  const existing = widget();
  if (existing?.render) return Promise.resolve(existing);
  const promise = new Promise<Widget>((resolve, reject) => {
    const script = document.createElement("script");
    const name = "__hlg_" + provider + "_ready";
    const callbacks = window as unknown as Record<string, () => void>;
    const finish = (api?: Widget) => {
      window.clearTimeout(timeout);
      delete callbacks[name];
      if (api?.render) resolve(api);
      else {
        loads.delete(provider);
        script.remove();
        reject(new Error("challenge_script_failed"));
      }
    };
    const timeout = window.setTimeout(() => finish(), 15000);
    callbacks[name] = () => finish(widget());
    script.src = scripts[provider] + "&onload=" + name;
    script.async = true;
    script.onerror = () => finish();
    document.head.appendChild(script);
  });
  loads.set(provider, promise);
  return promise;
}

export const ChallengeGate = forwardRef<ChallengeGateHandle, Props>(function ChallengeGate(
  { provider = "turnstile", siteKey, onToken }, ref,
) {
  const container = useRef<HTMLDivElement>(null);
  const current = useRef<{ api: Widget; id: WidgetID } | null>(null);
  const [status, setStatus] = useState("");
  const [retry, setRetry] = useState(0);

  useImperativeHandle(ref, () => ({
    reset() {
      onToken("");
      const widget = current.current;
      if (widget) {
        setStatus("");
        widget.api.reset(widget.id);
      }
    },
  }));

  useEffect(() => {
    const host = container.current;
    let mounted = true;
    onToken("");
    setStatus(siteKey ? "Loading challenge" : "Challenge unavailable");
    if (!siteKey || !host) return;
    function update(message: string, token = "") {
      if (!mounted) return;
      onToken(token);
      setStatus(message);
    }
    load(provider).then(api => {
      if (!mounted) return;
      const element = document.createElement("div");
      host.replaceChildren(element);
      setStatus("");
      const id = api.render(element, {
        sitekey: siteKey,
        theme: document.documentElement.dataset.theme === "dark" ? "dark" : "light",
        callback: token => update("Verified", token),
        "expired-callback": () => update("Challenge expired"),
        "error-callback": () => update("Challenge failed"),
      });
      current.current = { api, id };
    }).catch(() => update("Challenge unavailable"));
    return () => {
      mounted = false;
      const widget = current.current;
      current.current = null;
      if (widget?.api.remove) widget.api.remove(widget.id);
      else if (widget) widget.api.reset(widget.id);
      host.replaceChildren();
    };
  }, [siteKey, onToken, provider, retry]);

  return (
    <div className="w-full rounded-md border border-dashed bg-background p-2 text-center">
      <div ref={container} className="flex min-h-16 justify-center" />
      {status && <p role="status" className="mt-1 font-mono text-sm text-muted-foreground">{status}</p>}
      {siteKey && (status === "Challenge unavailable" || status === "Challenge failed") &&
        <button type="button" className="text-sm underline" onClick={() => setRetry(v => v + 1)}>Retry</button>}
    </div>
  );
});
