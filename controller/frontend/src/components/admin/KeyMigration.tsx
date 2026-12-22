import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  beginAdminCertificateOrder, finalizeAdminCertificateOrder, listAdminCertificates, listAdminRuntimeSecrets,
  registerZeroSSLEAB, reviewKeyMigration, runKeyMigration, type AdminProjectSetting, type AdminRuntimeSecret, type MigrationPlan,
} from "@/lib/api";

interface Props {
  enabled: boolean;
  provider: string;
  email: string;
  eabID: string;
  onSetting: (setting: AdminProjectSetting) => void;
  onSecret: (secret: AdminRuntimeSecret) => void;
  onRefresh: () => void;
}

const reasons: Record<string,string> = {
  changed: "Configuration changed. Review again.",
  blocked: "No keys switched. Check agent version, HTTPS reachability and pending configuration.",
  busy: "Another operation is running. Review again shortly.",
  delivery_pending: "Delivery not confirmed. Retry delivery without rotating keys again.",
  order_pending: "Finish the existing certificate order first.",
  unsupported: "This CA does not advertise account key rollover. The account was kept.",
  account_missing: "The CA did not find the existing account. Check the directory and account key.",
  account_changed: "The account or CA changed. Restore the original settings before retrying.",
  account_rejected: "CA declined the change. Your previous account key remains active.",
  account_retry: "CA response uncertain. Retry account migration to check which key is active.",
  account_unconfirmed: "New account key not confirmed. Retry account migration before renewal.",
};

export function KeyMigration(props: Props) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [plan, setPlan] = useState<MigrationPlan>();
  const [secrets, setSecrets] = useState<AdminRuntimeSecret[]>([]);
  const [roll, setRoll] = useState(false);
  const [issue, setIssue] = useState(false);
  const [terms, setTerms] = useState(false);
  const [domains, setDomains] = useState<string[]>([]);
  const [pendingOrder, setPendingOrder] = useState(false);
  const [messages, setMessages] = useState<string[]>([]);
  const [retry, setRetry] = useState(false);
  const account = secrets.find(s => s.key === "ACME_ACCOUNT_JWK");
  const eab = secrets.find(s => s.key === "ACME_EAB_HMAC_KEY")?.configured;
  const zero = props.provider === "zerossl";
  const register = issue && zero && !props.eabID && !eab && !account?.configured;
  const partial = issue && zero && !!props.eabID !== !!eab;
  const change = !!plan && (plan.keys.length > 0 || plan.nodes.some(n => n.legacy));
  const blocked = change && plan?.nodes.some(n => n.pending);
  const log = (msg: string) => setMessages(prev => [...prev, msg]);

  async function review() {
    setOpen(true); setBusy(true); setPlan(undefined); setMessages([]); setRetry(false);
    setTerms(false); setIssue(false);
    try {
      const [snapshot, keys, certs] = await Promise.all([reviewKeyMigration(), listAdminRuntimeSecrets(), listAdminCertificates()]);
      setPlan(snapshot); setSecrets(keys); setDomains(certs.managed_domains);
      setPendingOrder(!!certs.pending_order?.pending);
      setRoll(snapshot.accountPending || props.enabled && !certs.pending_order?.pending && keys.some(k => k.key === "ACME_ACCOUNT_JWK" && k.curve === "P-256"));
    } catch (err) { log(String(err)); } finally { setBusy(false); }
  }

  async function run(deliveryOnly: boolean) {
    if (busy || !plan) return;
    setBusy(true); setRetry(false);
    try {
      if (deliveryOnly || change) {
        log(deliveryOnly ? "Retrying delivery…" : "Checking all agents and preparing keys…");
        const result = await runKeyMigration(deliveryOnly ? "redeploy" : "cluster", plan.digest);
        if (result.status !== "applied" && result.status !== "current") {
          setRetry(result.status === "delivery_pending");
          log([reasons[result.status] ?? result.status, result.pending?.join(", ")].filter(Boolean).join(" "));
          return;
        }
        log(deliveryOnly ? "Node delivery complete." : "Node and signing keys are current.");
        if (deliveryOnly) return;
      }
      if (roll) {
        log("Checking the existing ACME account…");
        const result = await runKeyMigration("account");
        if (!["applied", "current"].includes(result.status)) { log(reasons[result.status] ?? result.status); return; }
        log("ACME account confirmed with P-384.");
      }
      if (register) {
        const saved = await registerZeroSSLEAB(props.email, true);
        props.onSetting(saved.account_email_setting);
        props.onSetting(saved.eab_key_id_setting);
        props.onSetting(saved.eab_alg_setting);
        props.onSecret(saved.eab_hmac_secret);
        log("ZeroSSL EAB credentials stored.");
      }
      if (issue) {
        const order = await beginAdminCertificateOrder();
        if (order.status !== "dns_added") { log(order.reason || order.status); return; }
        log("DNS validation in progress. The current certificate stays active. You can also follow the order in Certificates.");
        for (let i = 0; i < 10; i++) {
          await new Promise(resolve => window.setTimeout(resolve, 1000 * (i === 0 ? order.wait_seconds ?? 60 : 15)));
          const result = await finalizeAdminCertificateOrder();
          if (result.status === "issued") {
            log("Certificate issued. Sending to nodes…");
            const delivery = await runKeyMigration("redeploy");
            setRetry(delivery.status === "delivery_pending");
            log(delivery.status === "applied" ? "Certificate delivery complete." : "Check delivery for " + delivery.pending?.join(", "));
            return;
          }
          if (result.status !== "waiting") { log(result.reason || result.status); return; }
        }
        log("Check the pending order in Certificates.");
      }
    } catch (err) {
      log(String(err) + " Review current status before retrying. Completed steps are retained.");
    } finally {
      try { (await listAdminRuntimeSecrets()).forEach(props.onSecret); } catch { log("Refresh to check current keys."); }
      props.onRefresh(); setBusy(false);
    }
  }

  return <>
    <Button size="sm" variant="outline" onClick={review}>Review P-384 migration</Button>
    <Dialog open={open} onOpenChange={value => { if (!busy) setOpen(value); }}>
      <DialogContent className="max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>Migrate to P-384</DialogTitle>
          <DialogDescription>Upgrade every agent first. Keep this window open during migration. Completed steps are saved separately.</DialogDescription>
        </DialogHeader>
        {plan && !messages.length && <div className="space-y-3 text-sm">
          <p><strong>Signing keys</strong> · {plan.keys.map(k => k.replace(/^LG_|_SIGN_JWK$/g, "")).join(", ") || "Current"}</p>
          <p><strong>Enrolled nodes</strong> · {plan.nodes.length} total, {plan.nodes.filter(n => n.legacy).length} identities to migrate</p>
          {change && <p>All nodes must prepare successfully. The switch invalidates old tokens and reloads configuration and certificates on each node.</p>}
          {blocked && <p role="alert">Resolve pending configuration first on {plan.nodes.filter(n => n.pending).map(n => n.name).join(", ")}.</p>}
          {(props.enabled || plan.accountPending) && <div className="space-y-2 border-t pt-3">
            <p><strong>ACME</strong> · {zero ? "ZeroSSL" : props.provider} · {account?.curve ?? "New account"}</p>
            {pendingOrder ? <p>Complete the active order in Certificates before migrating ACME.</p> : <>
              {plan.accountPending && <p role="alert">Account confirmation is incomplete. Resume it before renewal. The saved candidate will be checked first.</p>}
              {!plan.accountPending && account?.curve === "P-256" && <label className="flex gap-2"><input type="checkbox" checked={roll} onChange={e => setRoll(e.target.checked)} />Rotate the existing account key and preserve the account.</label>}
              <label className="flex gap-2"><input type="checkbox" disabled={!props.enabled || !domains.length} checked={issue} onChange={e => setIssue(e.target.checked)} />Reissue now using DNS-01 and deploy to nodes. Otherwise wait for renewal.</label>
              {issue && <p className="break-all text-muted-foreground">{domains.join(", ")}</p>}
              {partial && <p role="alert">Incomplete EAB pair. Check Certificates before issuing.</p>}
              {zero && eab && props.eabID && <p>Reuse the saved ZeroSSL EAB credentials.</p>}
              {register && <label className="flex items-start gap-2"><input type="checkbox" checked={terms} onChange={e => setTerms(e.target.checked)} /><span>Send {props.email || "the saved email"} to ZeroSSL to register and generate EAB credentials. I accept the <a className="underline" href="https://zerossl.com/terms/" target="_blank" rel="noreferrer">ZeroSSL terms</a>.</span></label>}
              {register && !props.email && <p>Save the account email in Certificates first.</p>}
            </>}
          </div>}
        </div>}
        <div aria-live="polite" className="space-y-2 text-sm">{busy && !messages.length && "Checking configuration…"}{messages.map((m,i) => <p key={i}>{m}</p>)}</div>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={() => setOpen(false)}>Close</Button>
          {!messages.length && plan && !change && plan.nodes.length > 0 &&
            <Button variant="outline" disabled={busy} onClick={() => run(true)}>Retry delivery</Button>}
          {!messages.length ? <Button onClick={() => run(false)} disabled={busy || !plan || blocked || partial || (register && (!terms || !props.email)) || (!change && !roll && !issue)}>Migrate and deploy</Button> :
            retry ? <Button disabled={busy} onClick={() => run(true)}>Retry delivery</Button> :
              <Button variant="outline" disabled={busy} onClick={review}>Review again</Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}
