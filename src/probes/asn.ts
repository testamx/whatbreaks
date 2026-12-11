/**
 * IP → ASN via Team Cymru's DNS interface (no API key, no HTTP):
 *   dig TXT 34.216.184.93.origin.asn.cymru.com  → "15133 | 93.184.216.0/24 | EU | ripencc | 2008-06-02"
 *   dig TXT AS15133.asn.cymru.com                → "15133 | US | arin | 2007-03-19 | EDGECAST - Edgecast Inc., US"
 * IPv4 only for now (IPv6 uses origin6 with nibble format).
 */
export interface AsnInfo {
  asn: number;
  name?: string;
}

export function cymruOriginQuery(ip: string): string | undefined {
  const parts = ip.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p))) return undefined;
  return `${parts.reverse().join(".")}.origin.asn.cymru.com`;
}

/** Parses an origin TXT answer and returns the first ASN (multi-origin answers list several). */
export function parseCymruOrigin(txt: string): number | undefined {
  const first = txt.split("|")[0]?.trim().split(/\s+/)[0];
  const n = Number(first);
  return Number.isInteger(n) && n > 0 ? n : undefined;
}

export function parseCymruName(txt: string): string | undefined {
  const name = txt.split("|")[4]?.trim();
  return name || undefined;
}

export type TxtResolver = (name: string) => Promise<string[][]>;

export async function lookupAsn(ip: string, resolveTxt: TxtResolver): Promise<AsnInfo | undefined> {
  const q = cymruOriginQuery(ip);
  if (!q) return undefined;
  const origin = await resolveTxt(q);
  const asn = origin[0] ? parseCymruOrigin(origin[0].join("")) : undefined;
  if (!asn) return undefined;
  let name: string | undefined;
  try {
    const n = await resolveTxt(`AS${asn}.asn.cymru.com`);
    name = n[0] ? parseCymruName(n[0].join("")) : undefined;
  } catch {
    /* name is optional */
  }
  return { asn, name };
}
