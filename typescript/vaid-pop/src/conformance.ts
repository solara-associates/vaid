/**
 * Packaged cross-language PoP conformance check — the firewall, shipped in the
 * tarball. TypeScript mirror of `vaid_pop.conformance` (Python) and the Rust
 * `tests/conformance.rs` / `tests/completion_conformance.rs` gates.
 *
 * A consumer who has only `npm install vaid-pop` can prove the primitive they
 * installed reproduces the frozen cross-language vectors byte-for-byte:
 *
 * ```console
 * $ npx vaid-pop-conformance      # exit 0 = PASS, 1 = BLOCKER
 * ```
 *
 * The vectors are the ones bundled with the package (`vectors/*.json`). The Rust
 * and Python gates assert the identical vectors; a repo-level drift check proves
 * every copy is byte-identical, so Rust output == Python output == TypeScript
 * output == vector.
 *
 * This module reads its vectors from disk and is therefore the one Node-only
 * entry point in the package; the library surface itself is runtime-neutral.
 */

import { readFileSync } from 'node:fs';

import {
  ed25519PublicKey,
  ed25519Sign,
  fromBase64,
  fromHex,
  toBase64,
  toHex,
  type Ed25519Seed,
} from './crypto.js';
import { ASSURANCE_TIERS, type CompletionRecord } from './requestCompletion.js';
import {
  contentDigestSha256,
  HEADER_CONTENT_DIGEST,
  signatureBase,
  type RequestContext,
  type SignatureParams,
} from './rfc9421.js';
import type { RequestAuthPayload } from './requestAuth.js';
import { canonicalRequestSigningBytes, verifySignedPayload } from './vaidPop.js';

/** A cross-language byte-identity divergence — a hard BLOCKER. */
export class ConformanceError extends Error {
  override readonly name = 'ConformanceError';
}

/** The shape of a frozen vector file, as far as these checks read it. */
export interface Vector {
  digest_sha256_hex: string;
  ed25519: {
    private_key_seed_hex: string;
    public_key_hex: string;
    signature_hex: string;
  };
  input: Record<string, unknown>;
  assurance_tier_strings?: string[];
}

function loadVectorFile(name: string): Vector {
  // `../vectors` relative to this module resolves to the package's vectors/
  // directory from both `src/` (running from source) and `dist/` (installed).
  const url = new URL(`../vectors/${name}`, import.meta.url);
  return JSON.parse(readFileSync(url, 'utf8')) as Vector;
}

/** The operator-signing PoP vector bundled with the installed package. */
export function loadVector(): Vector {
  return loadVectorFile('operator_pop_v1.json');
}

/** The completion-record vector bundled with the installed package. */
export function loadCompletionVector(): Vector {
  return loadVectorFile('completion_v1.json');
}

function seedOf(v: Vector): Ed25519Seed {
  return fromHex(v.ed25519.private_key_seed_hex);
}

function assertHex(label: string, got: string, want: string): void {
  if (got !== want) {
    throw new ConformanceError(
      `${label} diverged from the frozen vector — BLOCKER\n  got    = ${got}\n  vector = ${want}`,
    );
  }
}

/** JCS + SHA-256 over the camelCase `RequestAuthPayload` == the frozen digest. */
export function checkDigest(v: Vector): void {
  const digest = canonicalRequestSigningBytes(v.input as unknown as RequestAuthPayload);
  assertHex('TypeScript PoP digest', toHex(digest), v.digest_sha256_hex);
  if (digest.length !== 32) {
    throw new ConformanceError(`digest must be 32 bytes, got ${digest.length}`);
  }
}

/**
 * The frozen seed derives the frozen public key, signs the frozen digest to the
 * frozen signature, and that signature verifies through the public verifier
 * path.
 */
export function checkSignature(v: Vector): void {
  const seed = seedOf(v);
  const publicKey = ed25519PublicKey(seed);
  assertHex('Ed25519 public key', toHex(publicKey), v.ed25519.public_key_hex);

  const digest = canonicalRequestSigningBytes(v.input as unknown as RequestAuthPayload);
  const signature = ed25519Sign(digest, seed);
  assertHex('TypeScript PoP signature', toHex(signature), v.ed25519.signature_hex);
  if (signature.length !== 64) {
    throw new ConformanceError(`signature must be 64 bytes, got ${signature.length}`);
  }

  // Round-trip through the verifier a third party would actually call.
  if (!verifySignedPayload(v.input, publicKey, fromHex(v.ed25519.signature_hex))) {
    throw new ConformanceError(
      'the frozen signature does not verify under verifySignedPayload — BLOCKER',
    );
  }
}

/**
 * The completion record: digest, signature, and — because this is the FIRST
 * vector with an enum — every `AssuranceTier` string, in order. The enum is the
 * most likely place for silent cross-language drift, since the string lands
 * inside the signed bytes.
 */
export function checkCompletion(v: Vector): void {
  const digest = canonicalRequestSigningBytes(v.input as unknown as CompletionRecord);
  assertHex('TypeScript completion digest', toHex(digest), v.digest_sha256_hex);

  const seed = seedOf(v);
  assertHex('completion public key', toHex(ed25519PublicKey(seed)), v.ed25519.public_key_hex);
  assertHex('TypeScript completion signature', toHex(ed25519Sign(digest, seed)), v.ed25519.signature_hex);

  const frozen = v.assurance_tier_strings;
  if (!frozen) throw new ConformanceError('completion vector is missing assurance_tier_strings');
  const ours = [...ASSURANCE_TIERS];
  if (JSON.stringify(ours) !== JSON.stringify(frozen)) {
    throw new ConformanceError(
      `AssuranceTier strings diverged from the frozen vector — BLOCKER\n` +
        `  got    = ${JSON.stringify(ours)}\n  vector = ${JSON.stringify(frozen)}`,
    );
  }
  if ((v.input as unknown as CompletionRecord).assuranceTier !== 'selfReported') {
    throw new ConformanceError(
      "the completion vector's declared tier must be the substantiated 'selfReported'",
    );
  }
}

/** One case of the RFC 9421 request-signing vector, as far as these checks read it. */
interface Rfc9421Case {
  covered_components: string[];
  signature_params: { created: number; nonce?: string; keyid?: string; alg?: string };
  request: {
    method: string;
    authority: string;
    path: string;
    query: string | null;
    headers: [string, string][];
    body_b64?: string;
    body_utf8?: string;
  };
  signature_base: string;
  ed25519: {
    private_key_seed_hex: string;
    public_key_hex: string;
    signature_hex?: string;
    signature_b64?: string;
  };
}

/** The RFC 9421 request-signing vector file. */
export interface Rfc9421Vector {
  cases: Record<string, Rfc9421Case>;
}

/** The RFC 9421 request-signing vector bundled with the installed package. */
export function loadRfc9421Vector(): Rfc9421Vector {
  const url = new URL('../vectors/request_sig_rfc9421_v1.json', import.meta.url);
  return JSON.parse(readFileSync(url, 'utf8')) as Rfc9421Vector;
}

/** Rebuild one case's context and parameters from the vector. */
function rfc9421Case(c: Rfc9421Case): {
  components: string[];
  ctx: RequestContext;
  params: SignatureParams;
} {
  const req = c.request;
  return {
    components: c.covered_components,
    ctx: {
      method: req.method,
      authority: req.authority,
      path: req.path,
      // `null` and `''` are DIFFERENT messages under §2.2.7; the vector's JSON
      // null is the absent-query case, which must become `undefined` and not ''.
      query: req.query === null ? undefined : req.query,
      headers: req.headers.map(([n, v]) => [n, v] as const),
    },
    params: {
      created: c.signature_params.created,
      nonce: c.signature_params.nonce,
      keyid: c.signature_params.keyid,
      alg: c.signature_params.alg,
    },
  };
}

/**
 * THE SIGNATURE BASE, byte for byte, for every case.
 *
 * Checked separately from the signature and BEFORE it, because a signature
 * mismatch names no cause: it cannot distinguish a wrong `@query` rule from a
 * wrong parameter order from a wrong key. A base-string diff names the line.
 */
export function checkRfc9421Bases(v: Rfc9421Vector): void {
  const names = Object.keys(v.cases ?? {});
  if (names.length === 0) {
    throw new ConformanceError('RFC 9421 vector has zero cases — BLOCKER');
  }
  for (const name of names) {
    const { components, ctx, params } = rfc9421Case(v.cases[name] as Rfc9421Case);
    const got = signatureBase(components, ctx, params);
    const want = (v.cases[name] as Rfc9421Case).signature_base;
    if (got !== want) {
      throw new ConformanceError(
        `${name}: signature base diverged from the frozen vector — BLOCKER\n` +
          `  got    = ${JSON.stringify(got)}\n  vector = ${JSON.stringify(want)}`,
      );
    }
  }
}

/**
 * The deterministic Ed25519 signature over each base, from the case's own seed.
 *
 * For `rfc9421_appendix_b26` the expected bytes are the RFC's OWN, so that case
 * is the only one here measuring us against the standard rather than against
 * our own encoder. Its absence is a BLOCKER in itself: a vector that lost its
 * external anchor still passes every self-check, which is exactly the state in
 * which a drift from RFC 9421 goes unseen.
 */
export function checkRfc9421Signatures(v: Rfc9421Vector): void {
  let sawAppendix = false;
  for (const name of Object.keys(v.cases ?? {})) {
    const c = v.cases[name] as Rfc9421Case;
    const { components, ctx, params } = rfc9421Case(c);
    const seed = fromHex(c.ed25519.private_key_seed_hex) as Ed25519Seed;
    const pub = toHex(ed25519PublicKey(seed));
    if (pub !== c.ed25519.public_key_hex) {
      throw new ConformanceError(
        `${name}: public key derived from the frozen seed diverged — BLOCKER\n` +
          `  got    = ${pub}\n  vector = ${c.ed25519.public_key_hex}`,
      );
    }
    const base = signatureBase(components, ctx, params);
    // Over the base ITSELF. Pre-hashing produces a valid signature over the
    // wrong bytes; that is the whole reason this vector exists.
    const sig = ed25519Sign(new TextEncoder().encode(base), seed);

    if (c.ed25519.signature_hex !== undefined) {
      if (toHex(sig) !== c.ed25519.signature_hex) {
        throw new ConformanceError(
          `${name}: signature diverged from the frozen vector — BLOCKER\n` +
            `  got    = ${toHex(sig)}\n  vector = ${c.ed25519.signature_hex}`,
        );
      }
    } else if (c.ed25519.signature_b64 !== undefined) {
      sawAppendix = true;
      const gotB64 = toBase64(sig);
      if (gotB64 !== c.ed25519.signature_b64) {
        throw new ConformanceError(
          `${name}: signature diverged from the RFC's own bytes — BLOCKER\n` +
            `  got    = ${gotB64}\n  vector = ${c.ed25519.signature_b64}`,
        );
      }
    } else {
      throw new ConformanceError(`${name}: case carries no expected signature — BLOCKER`);
    }
  }
  if (!sawAppendix) {
    throw new ConformanceError(
      "no case carried the RFC 9421 appendix signature — the vector's only external " +
        'anchor is gone — BLOCKER',
    );
  }
}

/** RFC 9530 Content-Digest agrees with the body each case carries. */
export function checkRfc9421ContentDigest(v: Rfc9421Vector): void {
  for (const name of Object.keys(v.cases ?? {})) {
    const req = (v.cases[name] as Rfc9421Case).request;
    let body: Uint8Array;
    if (req.body_b64 !== undefined) {
      body = fromBase64(req.body_b64);
    } else if (req.body_utf8 !== undefined) {
      body = new TextEncoder().encode(req.body_utf8);
    } else {
      continue;
    }
    const declared = req.headers.find(([n]) => n === HEADER_CONTENT_DIGEST)?.[1];
    if (declared !== undefined) {
      const computed = contentDigestSha256(body);
      if (declared !== computed) {
        throw new ConformanceError(
          `${name}: Content-Digest does not match the case's own body — BLOCKER\n` +
            `  header   = ${declared}\n  computed = ${computed}`,
        );
      }
    }
  }
}

/**
 * Run every firewall check against the bundled vectors. Throws
 * {@link ConformanceError} on any divergence; returns the vectors on PASS.
 */
export function run(): { pop: Vector; completion: Vector; rfc9421: Rfc9421Vector } {
  const pop = loadVector();
  checkDigest(pop);
  checkSignature(pop);
  const completion = loadCompletionVector();
  checkCompletion(completion);
  const rfc9421 = loadRfc9421Vector();
  checkRfc9421Bases(rfc9421);
  checkRfc9421Signatures(rfc9421);
  checkRfc9421ContentDigest(rfc9421);
  return { pop, completion, rfc9421 };
}

/** CLI entry point: exit 0 on PASS, 1 on any divergence. */
export function main(): number {
  let result;
  try {
    result = run();
  } catch (error) {
    console.error(
      `CROSS-LANGUAGE PoP FIREWALL: MISMATCH — BLOCKER\n${(error as Error).message}`,
    );
    return 1;
  }
  console.log(
    'CROSS-LANGUAGE PoP FIREWALL: PASS — installed vaid-pop == frozen vectors, byte-for-byte\n' +
      `  request digest    = ${result.pop.digest_sha256_hex}\n` +
      `  request signature = ${result.pop.ed25519.signature_hex}\n` +
      `  completion digest = ${result.completion.digest_sha256_hex}\n` +
      // Every vector run() checked is named here. A PASS line silent about a
      // vector it checked invites the reader to assume it did not.
      `  rfc9421    cases  = ${Object.keys(result.rfc9421.cases).length} ` +
      `(${Object.keys(result.rfc9421.cases).sort().join(', ')})`,
  );
  return 0;
}
