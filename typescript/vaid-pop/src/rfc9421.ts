/**
 * RFC 9421 HTTP Message Signatures, with RFC 9530 `Content-Digest`, Ed25519.
 *
 * The TypeScript half of the per-request signing scheme introduced in
 * `vaid-pop` 0.3.0. The Rust `vaid-pop` crate defines the canonical contract;
 * this is the **mirror**, and the two are held in agreement by
 * `vectors/request_sig_rfc9421_v1.json` — not by review.
 *
 * ## The one behavioural difference that matters
 *
 * The custom scheme in {@link ./vaidPop.js} signs `SHA-256(JCS(payload))`, a
 * 32-byte digest, with pure Ed25519. **RFC 9421 with `alg="ed25519"` signs the
 * signature base string itself**, with no pre-hash: Ed25519 already hashes
 * internally (SHA-512 over the message), so pre-hashing yields a perfectly
 * valid Ed25519 signature over the wrong bytes. That failure is
 * indistinguishable from a wrong key and has no diagnostic signal — it presents
 * as `401 proof of possession failed` and nothing more.
 *
 * RFC 9421 Appendix B.2.6 is what makes it detectable, and it is in the vector.
 *
 * ## Content-Digest is ours to provide here, deliberately
 *
 * The s941 supply-chain gate passed `http-message-signatures` (dhensby) 1.1.1
 * for TypeScript with exactly one caveat: **it has no `Content-Digest` support
 * at all**. It covers a `content-digest` header the caller supplies but neither
 * computes nor validates one. On TypeScript the body digest would therefore be
 * three lines of the partner's own `crypto` code — precisely the kind of
 * encoding step that diverges silently. {@link contentDigestSha256} and
 * {@link verifyContentDigest} close that in the SDK, with a vector case behind
 * them, rather than in prose in a handover document.
 */

import {
  ed25519Sign,
  ed25519Verify,
  sha256,
  toBase64,
  fromBase64,
  type Ed25519Seed,
} from './crypto.js';

/** The signature algorithm this module implements. The only one. */
export const ALG_ED25519 = 'ed25519';

/** `Signature-Input` field name (RFC 9421 §4.1). */
export const HEADER_SIGNATURE_INPUT = 'signature-input';
/** `Signature` field name (RFC 9421 §4.2). */
export const HEADER_SIGNATURE = 'signature';
/** `Content-Digest` field name (RFC 9530 §2). */
export const HEADER_CONTENT_DIGEST = 'content-digest';

/** Derived component: the request method (§2.2.1). */
export const C_METHOD = '@method';
/** Derived component: the request authority (§2.2.3). */
export const C_AUTHORITY = '@authority';
/** Derived component: the absolute path (§2.2.6). */
export const C_PATH = '@path';
/** Derived component: the query string including its leading `?` (§2.2.7). */
export const C_QUERY = '@query';

/** The SYNTHERA covered-component set, in signing order (ADR-0046 §3). */
export const SYNTHERA_COMPONENTS: readonly string[] = [
  C_METHOD,
  C_AUTHORITY,
  C_PATH,
  C_QUERY,
  'content-digest',
  'x-synthera-vaid',
  'x-synthera-tenant',
];

/**
 * Anything that prevents a signature base from being produced. Every one of
 * these fails the algorithm immediately and outputs no base, as RFC 9421 §2.5
 * requires: a partial base must never be signed or verified.
 */
export class Rfc9421Error extends Error {
  override readonly name = 'Rfc9421Error';
}

/**
 * The RFC 9421 signature parameters, in the order they are emitted.
 *
 * **The order is wire-visible and therefore frozen**: `created`, `keyid`,
 * `alg`, `nonce`. The parameters are serialized into the signed
 * `@signature-params` line, so reordering them changes every signature.
 *
 * Why this order: RFC 9421 does not mandate one, so interoperability with the
 * libraries a partner actually uses decides it. Measured, not assumed — the
 * Python `http-message-signatures` (pyauth) 3.0.0 library emits exactly this
 * order and offers no way to change it, while THIS language's library
 * (dhensby) takes the order as an explicit `params` list and can emit any.
 * One fixed and one flexible means the fixed one wins — so a TypeScript
 * partner must pass `['created','keyid','alg','nonce']`, and that is in the
 * SDK rather than left to a handover document.
 *
 * All but `created` are optional, and an absent one emits nothing at all. That
 * is not tidiness: RFC 9421 Appendix B.2.6 carries `created` and `keyid` and
 * neither `alg` nor `nonce`, so an implementation that unconditionally emits
 * all four cannot reproduce the RFC's own vector.
 */
export interface SignatureParams {
  readonly created: number;
  readonly keyid?: string;
  readonly alg?: string;
  readonly nonce?: string;
}

/**
 * The parameter order to hand the dhensby library's `params` option, so that
 * it emits what this estate's verifier rebuilds.
 */
export const SIGNATURE_PARAM_ORDER: readonly string[] = ['created', 'keyid', 'alg', 'nonce'];

/** The parameter set a SYNTHERA request carries: all four, `alg` fixed. */
export function syntheraParams(
  created: number,
  nonce: string,
  keyid: string,
): SignatureParams {
  return { created, keyid, alg: ALG_ED25519, nonce };
}

/**
 * The parts of a request the derived components are read from.
 *
 * `headers` holds **lowercased** field names, one entry per field instance in
 * message order. Multiple instances of one field are combined per §2.1: each
 * value trimmed, then joined with `", "`.
 */
export interface RequestContext {
  readonly method: string;
  readonly authority: string;
  readonly path: string;
  /**
   * The query string **without** its leading `?`. `undefined` and `''` are
   * different messages and produce different component values (§2.2.7).
   */
  readonly query?: string | undefined;
  readonly headers: readonly (readonly [string, string])[];
}

/**
 * A {@link RequestContext} carrying the three SYNTHERA covered headers.
 *
 * `content-digest` is computed here rather than taken from the caller, so a
 * signer cannot sign a digest that does not describe the body it is sending.
 */
export function buildRequestContext(args: {
  method: string;
  authority: string;
  path: string;
  body: Uint8Array;
  vaidBase64: string;
  tenantId: string;
  query?: string | undefined;
  extraHeaders?: readonly (readonly [string, string])[];
}): RequestContext {
  const headers: (readonly [string, string])[] = [
    [HEADER_CONTENT_DIGEST, contentDigestSha256(args.body)],
    ['x-synthera-vaid', args.vaidBase64],
    ['x-synthera-tenant', args.tenantId],
  ];
  for (const [name, value] of args.extraHeaders ?? []) {
    headers.push([name.toLowerCase(), value]);
  }
  return {
    method: args.method,
    authority: args.authority,
    path: args.path,
    query: args.query,
    headers,
  };
}

/**
 * The §2.1 component value for a field, or `undefined` if the message carries
 * no instance of it.
 *
 * Absent is `undefined`, never `''` — a covered component naming a field the
 * message does not carry is an error, because otherwise the base silently
 * covers the empty string and a verifier that also lacks the field agrees with
 * the signer about nothing.
 */
export function fieldValue(ctx: RequestContext, name: string): string | undefined {
  const values = ctx.headers.filter(([n]) => n === name).map(([, v]) => v.trim());
  return values.length === 0 ? undefined : values.join(', ');
}

/**
 * RFC 3986 §5.2.4 syntax-based normal form of a path, for `@path` (§2.2.6).
 *
 * Two things this does **not** do, both deliberate:
 *
 * - **It does not percent-decode.** §2.2.6 takes path components "before
 *   decoding any percent-encoded octets", under the simple string comparison
 *   rules of RFC 3986 §6.2.1. Decoding here would make `%2F` and `/` the same
 *   covered value, which they are not.
 * - **It does not collapse `//`.** An empty path segment is significant in RFC
 *   3986. GCP's external ALB *does* collapse it, which is a property of that
 *   hop; a signer that pre-collapsed to match it would hand the caller a
 *   signature over a path they did not ask for.
 */
export function normalisePath(path: string): string {
  if (path === '') return '/';

  const segments = path.split('/');
  if (!segments.includes('.') && !segments.includes('..')) {
    // Nothing to remove. Returning the input unchanged is what keeps
    // percent-encoding and empty segments untouched.
    return path;
  }

  const last = segments.length - 1;
  const out: string[] = [];
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg === '.') {
      // Contributes nothing, except that a trailing "." leaves the path ending
      // in a slash (§5.2.4 step 2B).
      if (i === last) out.push('');
    } else if (seg === '..') {
      // Step 2C. out[0] is the empty segment before an absolute path's leading
      // "/" and is never popped, so a path cannot climb above the root.
      if (out.length > 1) out.pop();
      if (i === last) out.push('');
    } else {
      out.push(seg as string);
    }
  }

  const joined = out.join('/');
  return joined === '' ? '/' : joined;
}

/** True iff `path` already equals what {@link normalisePath} produces. */
export function isNormalFormPath(path: string): boolean {
  return normalisePath(path) === path;
}

/**
 * RFC 8941 sf-string: the value in double quotes, `\` and `"` escaped. Rejects
 * anything that cannot appear in an sf-string rather than lossily encoding it.
 */
function sfString(value: string, what: string): string {
  // eslint-disable-next-line no-control-regex
  if (!/^[\x20-\x7e]*$/.test(value)) {
    throw new Rfc9421Error(
      `value for ${what} is not representable as an RFC 8941 sf-string`,
    );
  }
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/**
 * The `Signature-Input` value for one label and — identically — the component
 * value of the `@signature-params` line (§2.3).
 *
 * One function, so the header a signer sends and the bytes it signed cannot
 * disagree.
 */
export function signatureParamsValue(
  components: readonly string[],
  params: SignatureParams,
): string {
  const inner = components.map((c) => sfString(c, 'component name')).join(' ');
  let out = `(${inner});created=${params.created}`;
  // Frozen order: created, keyid, alg, nonce. See SignatureParams.
  if (params.keyid !== undefined) out += `;keyid=${sfString(params.keyid, 'keyid')}`;
  if (params.alg !== undefined) out += `;alg=${sfString(params.alg, 'alg')}`;
  if (params.nonce !== undefined) out += `;nonce=${sfString(params.nonce, 'nonce')}`;
  return out;
}

/**
 * Build the RFC 9421 §2.5 signature base: one line per covered component, each
 * terminated by LF, then the `@signature-params` line with **no** trailing LF.
 */
export function signatureBase(
  components: readonly string[],
  ctx: RequestContext,
  params: SignatureParams,
): string {
  const seen = new Set<string>();
  const lines: string[] = [];

  for (const name of components) {
    if (seen.has(name)) {
      throw new Rfc9421Error(
        `component identifier "${name}" appears more than once in the covered components`,
      );
    }
    seen.add(name);

    let value: string;
    if (name === C_METHOD) {
      value = ctx.method;
    } else if (name === C_AUTHORITY) {
      value = ctx.authority;
    } else if (name === C_PATH) {
      value = normalisePath(ctx.path);
    } else if (name === C_QUERY) {
      // §2.2.7: the entire query including the leading '?'; absent from the
      // message, the value is the '?' alone.
      value = ctx.query !== undefined ? `?${ctx.query}` : '?';
    } else if (name.startsWith('@')) {
      throw new Rfc9421Error(`unsupported derived component "${name}"`);
    } else {
      const resolved = fieldValue(ctx, name);
      if (resolved === undefined) {
        throw new Rfc9421Error(
          `covered component "${name}" names a field that is not present on the message`,
        );
      }
      value = resolved;
    }

    lines.push(`${sfString(name, 'component name')}: ${value}`);
  }

  lines.push(`"@signature-params": ${signatureParamsValue(components, params)}`);
  return lines.join('\n');
}

/**
 * The RFC 9530 §2 `Content-Digest` field value for a body: `sha-256=:<b64>:`.
 *
 * Always emitted for a request that has a body, including an empty one — the
 * digest of an empty body is a real digest, and omitting the field for an empty
 * body would let a body be added to a signed request whose covered components
 * did not mention one.
 */
export function contentDigestSha256(body: Uint8Array): string {
  return `sha-256=:${toBase64(sha256(body))}:`;
}

/**
 * Verify an RFC 9530 `Content-Digest` value against the body actually received.
 *
 * Only `sha-256` is accepted, as an exact single-member serialization. A
 * dictionary with more than one member is refused rather than parsed loosely:
 * loose parsing here is how a second digest member gets ignored.
 *
 * This is a **separate check from the signature**. The signature covers the
 * `content-digest` *field value*; only this ties that value to the bytes. A
 * verifier that checks the signature and not the digest has bound itself to a
 * claim about the body rather than to the body.
 */
export function verifyContentDigest(fieldValueText: string, body: Uint8Array): boolean {
  return fieldValueText.trim() === contentDigestSha256(body);
}

/** UTF-8/ASCII bytes of the signature base, which is what gets signed. */
function baseBytes(base: string): Uint8Array {
  return new TextEncoder().encode(base);
}

/**
 * Sign a request under RFC 9421 with Ed25519, returning the two field values
 * ready to send under `label`.
 */
export function signRequest(
  label: string,
  components: readonly string[],
  ctx: RequestContext,
  params: SignatureParams,
  seed: Ed25519Seed,
): { signatureInput: string; signature: string } {
  const base = signatureBase(components, ctx, params);
  // Over the base ITSELF — no pre-hash. See the module docs.
  const sig = ed25519Sign(baseBytes(base), seed);
  return {
    signatureInput: `${label}=${signatureParamsValue(components, params)}`,
    signature: `${label}=:${toBase64(sig)}:`,
  };
}

/**
 * Verify an RFC 9421 Ed25519 signature over a reconstructed signature base.
 *
 * The caller passes the covered component set and parameters it **expects**,
 * and this recomputes the base from the message actually received. It does not
 * read the covered component list out of the presented `Signature-Input` and
 * trust it: a verifier that signs whatever the presenter says it signed
 * verifies nothing. Use {@link parseSignatureInput} to read the presented
 * values and compare them against policy first.
 *
 * A forged signature is `false`, never a throw.
 */
export function verifyRequest(
  components: readonly string[],
  ctx: RequestContext,
  params: SignatureParams,
  publicKey: Uint8Array,
  signature: Uint8Array,
): boolean {
  const base = signatureBase(components, ctx, params);
  return ed25519Verify(signature, baseBytes(base), publicKey);
}

/** What a presented `Signature-Input` says, before any of it is trusted. */
export interface PresentedSignatureInput {
  readonly label: string;
  readonly components: readonly string[];
  readonly params: SignatureParams;
}

/**
 * Parse a single-signature `Signature-Input` value, or `undefined`.
 *
 * Deliberately narrow: exactly one signature, the four parameters this module
 * emits, no component parameters. A message carrying anything else is refused
 * rather than partially understood — the covered set is a security decision,
 * and a parser that skips what it does not recognise makes it silently.
 */
export function parseSignatureInput(
  fieldValueText: string,
): PresentedSignatureInput | undefined {
  const text = fieldValueText.trim();
  const eq = text.indexOf('=');
  if (eq < 0) return undefined;
  const label = text.slice(0, eq).trim();
  const rest = text.slice(eq + 1).trim();
  if (!rest.startsWith('(')) return undefined;
  const close = rest.indexOf(')');
  if (close < 0) return undefined;

  const components: string[] = [];
  const innerText = rest.slice(1, close).trim();
  if (innerText !== '') {
    for (const tok of innerText.split(/\s+/)) {
      if (tok.length < 2 || !tok.startsWith('"') || !tok.endsWith('"')) return undefined;
      const inner = tok.slice(1, -1);
      if (inner.includes('"') || inner.includes('\\')) return undefined;
      components.push(inner);
    }
  }

  let created: number | undefined;
  let nonce: string | undefined;
  let keyid: string | undefined;
  let alg: string | undefined;
  for (const part of rest.slice(close + 1).split(';')) {
    if (part === '') continue;
    const pEq = part.indexOf('=');
    if (pEq < 0) return undefined;
    const key = part.slice(0, pEq);
    const raw = part.slice(pEq + 1);
    if (key === 'created') {
      if (!/^-?\d+$/.test(raw)) return undefined;
      created = Number.parseInt(raw, 10);
    } else if (key === 'nonce' || key === 'keyid' || key === 'alg') {
      if (raw.length < 2 || !raw.startsWith('"') || !raw.endsWith('"')) return undefined;
      const value = raw.slice(1, -1);
      if (key === 'nonce') nonce = value;
      else if (key === 'keyid') keyid = value;
      else alg = value;
    } else {
      // An unknown parameter is refused, not skipped.
      return undefined;
    }
  }
  if (created === undefined) return undefined;

  return { label, components, params: { created, nonce, keyid, alg } };
}

/**
 * Decode a single-signature `Signature` value (`label=:base64:`). Returns
 * `undefined` unless it carries `expectLabel`.
 */
export function parseSignature(
  fieldValueText: string,
  expectLabel: string,
): Uint8Array | undefined {
  const text = fieldValueText.trim();
  const eq = text.indexOf('=');
  if (eq < 0) return undefined;
  if (text.slice(0, eq).trim() !== expectLabel) return undefined;
  const rest = text.slice(eq + 1).trim();
  if (rest.length < 2 || !rest.startsWith(':') || !rest.endsWith(':')) return undefined;
  try {
    return fromBase64(rest.slice(1, -1));
  } catch {
    return undefined;
  }
}
