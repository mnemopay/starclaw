/**
 * Long messages for chat channels. Every platform caps one message (Telegram 4096 chars, Discord 2000, a Slack section
 * block 3000). An approval request must reach the owner IN FULL: a request cut to fit would let them approve a payload
 * whose end they never saw. So long text is split into numbered parts, sent in order, and the Approve/Deny controls go
 * on the LAST part only, after everything else has been delivered. Nothing is ever cut silently.
 */

/** Per-message caps of each platform, minus room for the part label. */
export const TELEGRAM_CHUNK = 3900;
export const SLACK_CHUNK = 2800;
export const DISCORD_CHUNK = 1850;
export const WHATSAPP_CHUNK = 3800;
export const SIGNAL_CHUNK = 3800;

/**
 * Split `text` into pieces of at most `max` UTF-16 code units, preferring to cut at a line break and never inside a
 * surrogate pair. Every piece is non-empty; the pieces concatenate (with the eaten newlines) back to `text`.
 */
export function splitMessage(text: string, max: number): string[] {
  if (!Number.isInteger(max) || max < 8) throw new Error('splitMessage: max must be an integer >= 8');
  const out: string[] = [];
  let rest = text;
  while (rest.length > max) {
    let cut = rest.lastIndexOf('\n', max);
    if (cut < Math.floor(max / 2)) cut = max; // no usable line break: hard cut
    const code = rest.charCodeAt(cut - 1);
    if (cut === max && code >= 0xd800 && code <= 0xdbff) cut--; // do not orphan a high surrogate
    out.push(rest.slice(0, cut));
    rest = rest.slice(cut);
    if (rest.startsWith('\n')) rest = rest.slice(1);
  }
  if (rest.length || out.length === 0) out.push(rest);
  return out;
}

/**
 * Split for a channel and label the parts. One part comes back exactly as given (no label); several come back as
 * `"<tag> part i/n\n<piece>"`, each at most `max` chars. `tag` should identify the request (e.g. its short id).
 */
export function chunkForChannel(text: string, max: number, tag: string): string[] {
  const label = (i: number, n: number) => `${tag} part ${i}/${n}\n`;
  const reserve = label(99, 99).length;
  if (max - reserve < 8) throw new Error('chunkForChannel: max too small for the label');
  if (text.length <= max) return [text];
  const pieces = splitMessage(text, max - reserve);
  return pieces.map((p, i) => label(i + 1, pieces.length) + p);
}

/**
 * How long to wait before retrying a 429 (rate limited) response. Reads the platform's own hint (Telegram
 * `parameters.retry_after`, Discord `retry_after`, both in seconds; or a `Retry-After` header) and caps it so a hostile
 * or broken answer cannot park a send for long. A multi-part approval sends several messages back to back, which is
 * exactly when per-channel rate limits bite.
 */
export function retryAfterMs(res: { headers: { get(name: string): string | null } }, body: unknown, o: { defaultMs?: number; maxMs?: number } = {}): number {
  const def = o.defaultMs ?? 1000;
  const cap = o.maxMs ?? 15_000;
  const b = body as any;
  const candidates = [b?.parameters?.retry_after, b?.retry_after, res.headers.get('retry-after')];
  for (const c of candidates) {
    const n = typeof c === 'number' ? c : typeof c === 'string' ? Number(c) : NaN;
    if (Number.isFinite(n) && n >= 0) return Math.min(cap, Math.max(0, Math.ceil(n * 1000)));
  }
  return Math.min(cap, def);
}

/** Retry budget for 429 answers while sending one message. */
export const MAX_429_RETRIES = 3;
export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
