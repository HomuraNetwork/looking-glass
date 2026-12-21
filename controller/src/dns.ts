export interface DNSRecord {
  type: "A" | "AAAA" | "TXT";
  name: string;
  content: string;
}

export interface NodeDomainBaseInput {
  nodeID: string;
  base: string;
  v4Base?: string;
  v6Base?: string;
  singleBase?: boolean;
  prefix?: string;
  domain?: string;
  domainV4?: string;
  domainV6?: string;
}

export function nodeDomainsFromBases(input: NodeDomainBaseInput): { domain: string; domain_v4: string; domain_v6: string } {
  const base = normalizeBase(input.base);
  const prefix = normalizeLabel(input.prefix || input.nodeID);
  let generated: { domain: string; domain_v4: string; domain_v6: string };
  if (input.singleBase) {
    generated = {
      domain: `${prefix}.${base}`,
      domain_v4: `${prefix}-v4.${base}`,
      domain_v6: `${prefix}-v6.${base}`,
    };
  } else {
    generated = {
      domain: domainFromPrefixBase(prefix, input.base),
      domain_v4: domainFromPrefixBase(prefix, input.v4Base || input.base),
      domain_v6: domainFromPrefixBase(prefix, input.v6Base || input.base),
    };
  }
  return {
    domain: input.domain ? normalizeDomain(input.domain) : generated.domain,
    domain_v4: input.domainV4 ? normalizeDomain(input.domainV4) : generated.domain_v4,
    domain_v6: input.domainV6 ? normalizeDomain(input.domainV6) : generated.domain_v6,
  };
}

export function dnsRecordsForNode(input: NodeDomainBaseInput & { ipv4: string; ipv6: string }): DNSRecord[] {
  const domains = nodeDomainsFromBases(input);
  return [
    { type: "A", name: domains.domain, content: input.ipv4 },
    { type: "AAAA", name: domains.domain, content: input.ipv6 },
    { type: "A", name: domains.domain_v4, content: input.ipv4 },
    { type: "AAAA", name: domains.domain_v6, content: input.ipv6 },
  ];
}

export type DNSReview = DNSRecord & {
  action: "replace" | "delete";
  record_id: string;
  current: string;
  comment: string;
  zone: string;
};

type ProviderRecord = { id?: string; name?: string; type?: string; content?: string; comment?: string };

// TXT records for ACME have a separate lifecycle. Node writes must target
// one exact A/AAAA record, never the first result in a shared record set.
export async function changeNodeRecord(
  credentials: { token: string; zoneID: string },
  owner: string,
  record: DNSRecord,
  mode: "create" | "save" | "delete" | "agent",
  deadline: number,
  approval?: DNSReview,
): Promise<(DNSRecord & { action: "created" | "updated" | "unchanged" | "deleted" | "skipped" }) | DNSReview> {
  const { token, zoneID } = credentials;
  const { name, type, content } = record;
  if (type !== "A" && type !== "AAAA") throw new Error("invalid_dns_type");
  const root = `/zones/${zoneID}/dns_records`;
  const query = new URLSearchParams({ type, name });
  const { result = [] } = await cloudflareFetch(token, `${root}?${query}`, {}, deadline);
  const comment = owner.startsWith("draft:") ? "HLG admin DNS" : `HLG node ${owner}`;
  const body = JSON.stringify({ name, type, content, comment, ttl: 300, proxied: false });
  if (!result.length) {
    if (approval) throw new Error("record_changed");
    if (mode === "delete") return { ...record, action: "unchanged" };
    await cloudflareFetch(token, root, { method: "POST", body }, deadline);
    return { ...record, action: "created" };
  }

  const [match] = result;
  // A later IP report must not claim a record the operator chose to keep.
  // Older generic comments do not establish ownership by this node.
  if (mode === "agent" && (result.length !== 1 || match.comment !== comment)) {
    return { ...record, action: "skipped" };
  }
  if (result.length !== 1 || !match.id || !match.content || match.type !== type ||
      match.name?.toLowerCase() !== name.toLowerCase()) throw new Error("ambiguous_dns_record");
  const ours = match.comment === comment;
  if (!ours && match.comment?.startsWith("HLG node ")) throw new Error("another_node");
  if (mode === "delete" && (match.content !== content || (!ours && match.comment !== "HLG admin DNS"))) {
    throw new Error("unverified_old_record");
  }
  const review: DNSReview = {
    type, name, content, zone: zoneID, record_id: match.id, current: match.content, comment: match.comment ?? "",
    action: mode === "delete" ? "delete" : "replace",
  };
  if (approval) {
    // Reloaded after the dialog: reject stale confirmations, including a
    // replacement with the same name but a different provider record ID.
    if (Object.keys(review).some((key) => review[key as keyof DNSReview] !== approval[key as keyof DNSReview])) {
      throw new Error("record_changed");
    }
  } else if (mode === "delete" || mode === "create" || (mode === "save" && !ours)) {
    return review;
  }
  const url = `${root}/${encodeURIComponent(match.id)}`;
  if (mode === "delete") {
    await cloudflareFetch(token, url, { method: "DELETE" }, deadline);
    return { ...record, action: "deleted" };
  }
  if (ours && match.content === content) return { ...record, action: "unchanged" };
  await cloudflareFetch(token, url, { method: "PATCH", body }, deadline);
  return { ...record, action: "updated" };
}

export async function upsertDNSRecord(token: string, zoneID: string, record: DNSRecord, deadline?: number): Promise<DNSRecord & { action: string }> {
  const query = new URLSearchParams({ type: record.type, name: record.name });
  const existing = await cloudflareFetch(token, `/zones/${zoneID}/dns_records?${query.toString()}`, {}, deadline);
  const body: DNSRecord & { ttl: number; proxied?: boolean; comment: string } = {
    ...record,
    ttl: 300,
    comment: "HLG admin DNS",
  };
  if (record.type !== "TXT") body.proxied = false;
  const id = existing.result?.[0]?.id;
  if (id) {
    await cloudflareFetch(token, `/zones/${zoneID}/dns_records/${id}`, { method: "PATCH", body: JSON.stringify(body) }, deadline);
    return { action: "updated", ...record };
  }
  await cloudflareFetch(token, `/zones/${zoneID}/dns_records`, { method: "POST", body: JSON.stringify(body) }, deadline);
  return { action: "created", ...record };
}

export async function deleteDNSRecord(token: string, zoneID: string, record: Pick<DNSRecord, "type" | "name">, deadline?: number): Promise<Array<Pick<DNSRecord, "type" | "name"> & { action: string }>> {
  const query = new URLSearchParams({ type: record.type, name: record.name });
  const existing = await cloudflareFetch(token, `/zones/${zoneID}/dns_records?${query.toString()}`, {}, deadline);
  const deleted = [];
  for (const match of existing.result ?? []) {
    if (!match.id) continue;
    await cloudflareFetch(token, `/zones/${zoneID}/dns_records/${match.id}`, { method: "DELETE" }, deadline);
    deleted.push({ action: "deleted", ...record });
  }
  return deleted;
}

function domainFromPrefixBase(prefix: string, base: string): string {
  return `${prefix}.${normalizeBase(base)}`;
}

function normalizeBase(base: string): string {
  return base.trim().replace(/^\.+/, "");
}

function normalizeDomain(domain: string): string {
  return normalizeBase(domain);
}

function normalizeLabel(label: string): string {
  return label.trim().replace(/^\.+|\.+$/g, "");
}

async function cloudflareFetch(token: string, path: string, init: RequestInit = {}, deadline?: number): Promise<{ result?: ProviderRecord[] }> {
  // Never start a request whose timeout could outlive our per-node lease.
  if (deadline !== undefined && Date.now() + 11000 >= deadline * 1000) throw new Error("node_dns_lock_expiring");
  const response = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
    ...init,
    signal: init.signal ?? AbortSignal.timeout(10000),
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      ...(init.headers ?? {}),
    },
  });
  const body = (await response.json()) as { success?: boolean; result?: ProviderRecord[]; errors?: unknown };
  if (!response.ok || body.success === false) throw new Error(`cloudflare_api_failed:${response.status}`);
  return body;
}
