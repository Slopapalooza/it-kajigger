// Reads what the certificates section shows and checks from one certificate (agent protocol 16.25): subject, issuer,
// validity, key, whether it is a CA, and its SHA-1 thumbprint. A small DER reader, not a full X.509 parser: the server
// and the agent check every certificate again, including its signature, which is not verified here.

export type CertInfo = {
  subject: string; issuer: string; selfIssued: boolean; notBefore: Date; notAfter: Date;
  keyType: "RSA" | "EC" | "other"; keyBits: number; ca: boolean | null; thumbprint: string;
};
/** `data` is what the part stores: the PEM block, or the base64 of the DER. */
export type CertRead = { data: string; info: CertInfo | null; error: string | null };

// ---------------------------------------------------------------- SHA-1 (the thumbprint Windows shows)

export function sha1Hex(bytes: Uint8Array): string {
  const ml = bytes.length;
  const withPad = new Uint8Array(((ml + 9 + 63) >> 6) << 6);
  withPad.set(bytes);
  withPad[ml] = 0x80;
  const bits = ml * 8;
  const view = new DataView(withPad.buffer);
  view.setUint32(withPad.length - 8, Math.floor(bits / 0x100000000));
  view.setUint32(withPad.length - 4, bits >>> 0);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  for (let off = 0; off < withPad.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (let i = 16; i < 80; i++) { const x = w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!; w[i] = (x << 1) | (x >>> 31); }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      const [f, k] = i < 20 ? [(b & c) | (~b & d), 0x5a827999] : i < 40 ? [b ^ c ^ d, 0x6ed9eba1] : i < 60 ? [(b & c) | (b & d) | (c & d), 0x8f1bbcdc] : [b ^ c ^ d, 0xca62c1d6];
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]!) >>> 0;
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  return [h0, h1, h2, h3, h4].map((x) => x.toString(16).padStart(8, "0")).join("");
}

// ---------------------------------------------------------------- DER

type Node = { tag: number; start: number; body: number; end: number };

function readNode(b: Uint8Array, at: number, limit = b.length): Node {
  if (at + 2 > limit) throw new Error("truncated");
  const tag = b[at]!;
  if ((tag & 0x1f) === 0x1f) throw new Error("long tags are not used in certificates");
  let len = b[at + 1]!;
  let body = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || body + n > limit) throw new Error("bad length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[body + i]!;
    body += n;
  }
  const end = body + len;
  if (end > limit) throw new Error("truncated");
  return { tag, start: at, body, end };
}

function children(b: Uint8Array, n: Node): Node[] {
  const out: Node[] = [];
  for (let at = n.body; at < n.end;) { const c = readNode(b, at, n.end); out.push(c); at = c.end; }
  return out;
}

function oid(b: Uint8Array, n: Node): string {
  const bytes = b.subarray(n.body, n.end);
  if (!bytes.length) return "";
  const parts = [Math.min(2, Math.floor(bytes[0]! / 40)), bytes[0]! - Math.min(2, Math.floor(bytes[0]! / 40)) * 40];
  let v = 0;
  for (let i = 1; i < bytes.length; i++) {
    v = v * 128 + (bytes[i]! & 0x7f);
    if (!(bytes[i]! & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}

function text(b: Uint8Array, n: Node): string {
  const bytes = b.subarray(n.body, n.end);
  if (n.tag === 0x1e) { // BMPString
    let s = "";
    for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode((bytes[i]! << 8) | bytes[i + 1]!);
    return s;
  }
  if (n.tag === 0x0c) return new TextDecoder().decode(bytes);
  return Array.from(bytes, (x) => String.fromCharCode(x)).join("");
}

const NAME_KEYS: Record<string, string> = {
  "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.5": "SERIALNUMBER",
  "1.2.840.113549.1.9.1": "E", "0.9.2342.19200300.100.1.25": "DC",
};

function name(b: Uint8Array, n: Node): string {
  const out: string[] = [];
  for (const set of children(b, n)) {
    for (const atv of children(b, set)) {
      const [k, v] = children(b, atv);
      if (!k || !v) continue;
      const key = oid(b, k);
      out.push(`${NAME_KEYS[key] ?? key}=${text(b, v)}`);
    }
  }
  return out.reverse().join(", ");
}

function time(b: Uint8Array, n: Node): Date {
  const s = text(b, n);
  const m = n.tag === 0x17 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(s);
  if (!m) throw new Error("bad time");
  let year = Number(m[1]);
  if (n.tag === 0x17) year += year < 50 ? 2000 : 1900;
  return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)));
}

const same = (b: Uint8Array, x: Node, y: Node) => x.end - x.start === y.end - y.start && b.subarray(x.start, x.end).every((v, i) => v === b[y.start + i]);

/** Reads a DER certificate; throws on anything that is not one. */
export function parseCertificate(der: Uint8Array): CertInfo {
  const cert = readNode(der, 0);
  if (cert.tag !== 0x30 || cert.end !== der.length) throw new Error("not a certificate");
  const [tbs] = children(der, cert);
  if (!tbs || tbs.tag !== 0x30) throw new Error("not a certificate");
  const f = children(der, tbs);
  let i = f[0]?.tag === 0xa0 ? 1 : 0; // explicit version
  i += 2; // serial number, signature algorithm
  const issuer = f[i++];
  const validity = f[i++];
  const subject = f[i++];
  const spki = f[i++];
  if (!issuer || !validity || !subject || !spki || issuer.tag !== 0x30 || subject.tag !== 0x30 || spki.tag !== 0x30) throw new Error("not a certificate");
  const [nb, na] = children(der, validity);
  if (!nb || !na) throw new Error("not a certificate");

  const [alg, key] = children(der, spki);
  const [algOid, params] = alg ? children(der, alg) : [];
  const keyOid = algOid ? oid(der, algOid) : "";
  let keyType: CertInfo["keyType"] = "other";
  let keyBits = 0;
  if (keyOid === "1.2.840.113549.1.1.1" && key) {
    keyType = "RSA";
    const rsa = readNode(der, key.body + 1, key.end); // skip the unused-bits byte
    const [mod] = children(der, rsa);
    if (mod) {
      let at = mod.body;
      while (at < mod.end && der[at] === 0) at++;
      keyBits = (mod.end - at) * 8 - (at < mod.end ? Math.clz32(der[at]!) - 24 : 0);
    }
  } else if (keyOid === "1.2.840.10045.2.1") {
    keyType = "EC";
    const curve = params ? oid(der, params) : "";
    keyBits = ({ "1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521 } as Record<string, number>)[curve] ?? 0;
  }

  let ca: boolean | null = null;
  const ext = f.find((x) => x.tag === 0xa3);
  if (ext) {
    const [list] = children(der, ext);
    for (const e of list ? children(der, list) : []) {
      const parts = children(der, e);
      if (parts[0] && oid(der, parts[0]) === "2.5.29.19") {
        const octets = parts[parts.length - 1]!;
        const seq = readNode(der, octets.body, octets.end);
        const first = children(der, seq)[0];
        ca = !!first && first.tag === 0x01 && der[first.body] !== 0;
      }
    }
  }
  return {
    subject: name(der, subject), issuer: name(der, issuer), selfIssued: same(der, issuer, subject),
    notBefore: time(der, nb), notAfter: time(der, na), keyType, keyBits, ca, thumbprint: sha1Hex(der),
  };
}

// ---------------------------------------------------------------- pasted text and files

function b64ToBytes(s: string): Uint8Array | null {
  const clean = s.replace(/\s+/g, "");
  if (!clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
  try {
    const bin = atob(clean);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

export function bytesToB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

/** A PFX (PKCS #12) starts with a version number where a certificate has its signed part. */
function looksLikePfx(der: Uint8Array): boolean {
  try {
    const top = readNode(der, 0);
    return top.tag === 0x30 && children(der, top)[0]?.tag === 0x02;
  } catch {
    return false;
  }
}

const PRIVATE = "This holds a private key. Certificates here are public certificates only: export the certificate without its key (a .cer or .crt file).";

/** Reads pasted text: one PEM CERTIFICATE block, or the base64 of a DER certificate. */
export function readCertificateText(input: string): CertRead {
  const t = input.trim();
  if (!t) return { data: "", info: null, error: "Paste a certificate, or choose a file." };
  if (/PRIVATE KEY/.test(t)) return { data: t, info: null, error: PRIVATE };
  let der: Uint8Array | null;
  let data: string;
  if (t.includes("-----BEGIN")) {
    const blocks = t.match(/-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g) ?? [];
    const certs = blocks.filter((x) => x.startsWith("-----BEGIN CERTIFICATE-----"));
    if (blocks.length !== 1 || certs.length !== 1) {
      return { data: t, info: null, error: certs.length > 1 ? "Paste one certificate at a time: add the others as separate certificates." : "Paste one block that starts with -----BEGIN CERTIFICATE-----." };
    }
    data = certs[0]!.replace(/\r\n/g, "\n");
    der = b64ToBytes(data.replace(/-----(BEGIN|END) CERTIFICATE-----/g, ""));
  } else {
    data = t.replace(/\s+/g, "");
    der = b64ToBytes(data);
  }
  if (!der) return { data, info: null, error: "This is not a certificate: paste a PEM block or the base64 of a .cer file." };
  if (data.length > 16384) return { data, info: null, error: "A certificate is at most 16,384 characters here." };
  if (looksLikePfx(der)) return { data, info: null, error: PRIVATE };
  try {
    return { data, info: parseCertificate(der), error: null };
  } catch {
    return { data, info: null, error: "This could not be read as an X.509 certificate." };
  }
}

/** Reads a chosen file (PEM or DER) into the text the part stores. */
export async function readCertificateFile(file: File): Promise<CertRead> {
  if (/\.(pfx|p12)$/i.test(file.name)) return { data: "", info: null, error: PRIVATE };
  if (file.size > 64 * 1024) return { data: "", info: null, error: "That file is too large for one certificate." };
  const bytes = new Uint8Array(await file.arrayBuffer());
  const head = new TextDecoder().decode(bytes.subarray(0, 64));
  if (head.includes("-----BEGIN") || /^[\sA-Za-z0-9+/=]+$/.test(new TextDecoder().decode(bytes))) return readCertificateText(new TextDecoder().decode(bytes));
  return readCertificateText(bytesToB64(bytes));
}
