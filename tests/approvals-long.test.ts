/**
 * Long approval requests reach the owner IN FULL on every chat channel. Before this, Telegram cut the text at 3,900
 * chars, Slack at 2,800 and Discord at 1,800, silently, and put the Approve button on the cut message: the owner could
 * approve a command or diff whose end they had never seen. Now the text is split into numbered parts, sent in order,
 * and the buttons (or the reply code) are on the LAST part only. No real network: fakes only.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { DISCORD_CHUNK, SLACK_CHUNK, TELEGRAM_CHUNK, chunkForChannel, retryAfterMs, splitMessage } from '../src/channels/chunks';
import { CodeApprover } from '../src/channels/codeApproval';
import { DiscordApi, DiscordApprover, FetchDiscordApi } from '../src/channels/discord';
import { FetchSlackApi, SlackApi, SlackApprover } from '../src/channels/slack';
import { FetchTelegramApi, TelegramApi, TelegramApprover } from '../src/channels/telegram';
import { WhatsAppApi, WhatsAppApprover } from '../src/channels/whatsapp';
import { describeRequest, type ApprovalRequest } from '../src/governance/types';

const ID = '11111111-2222-3333-4444-555555555555';
/** A multi-line "diff" of the given size with a marker on the very last line: the thing a cut would hide. */
const bigDetail = (chars: number) => {
  const lines: string[] = [];
  let n = 0;
  while (lines.join('\n').length < chars) lines.push(`+const line${n} = ${'x'.repeat(40)}; // ${n++}`);
  lines.push('+module.exports = { execute }; // END-OF-PAYLOAD-MARKER');
  return lines.join('\n');
};
const REQ = (detail: string): ApprovalRequest => ({
  id: ID,
  action: { class: 'exec', target: 'sandbox:js', summary: 'Run generated JavaScript', detail },
  provenance: { tainted: false, sources: [] },
  reason: 'policy default',
  escalatedByTaint: false,
  expiresAt: Date.now() + 60_000,
});
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Strip the "[Approval xxxxxxxx] part i/n\n" labels and join: must give back the original text. */
const unlabel = (parts: string[]) => parts.map((p) => p.replace(/^\[Approval [0-9a-f]{8}\] part \d+\/\d+\n/, ''));

describe('splitMessage / chunkForChannel', () => {
  test('short text is returned as is, unlabelled', () => {
    assert.deepEqual(splitMessage('abc', 10), ['abc']);
    assert.deepEqual(chunkForChannel('abc', 100, '[t]'), ['abc']);
    assert.deepEqual(splitMessage('', 10), ['']);
  });
  test('splits at line breaks when it can, hard-cuts a long line, never produces an empty or oversized piece, and loses nothing', () => {
    const text = Array.from({ length: 300 }, (_, i) => `line ${i} ${'y'.repeat(i % 37)}`).join('\n') + '\n' + 'z'.repeat(5000) + '\nTAIL';
    for (const max of [50, 333, 1900, 3900]) {
      const parts = splitMessage(text, max);
      assert.ok(parts.length > 1);
      for (const p of parts) assert.ok(p.length > 0 && p.length <= max, `piece of ${p.length} for max ${max}`);
      // Pieces cut at a line break lost that one "\n"; rejoining with it must reproduce the text.
      const rejoined = parts.reduce((acc, p) => (acc === '' ? p : text.startsWith(acc + p) ? acc + p : acc + '\n' + p), '');
      assert.equal(rejoined, text, `lossless for max ${max}`);
    }
  });
  test('never splits inside a surrogate pair (emoji)', () => {
    const text = 'ab' + '😀'.repeat(20); // each emoji is 2 UTF-16 units
    for (const max of [9, 10, 11, 13]) {
      for (const p of splitMessage(text, max)) {
        assert.ok(p.length <= max);
        assert.equal(p, Array.from(p).join(''), 'no lone surrogate');
        assert.doesNotMatch(p, /[\ud800-\udbff]$/);
      }
    }
  });
  test('labelled parts stay within the cap and are numbered', () => {
    const text = 'q'.repeat(10_000);
    const parts = chunkForChannel(text, 1850, '[Approval 11111111]');
    assert.ok(parts.length >= 6);
    parts.forEach((p, i) => {
      assert.ok(p.length <= 1850, `part ${i} is ${p.length} chars`);
      assert.match(p, new RegExp(`^\\[Approval 11111111\\] part ${i + 1}/${parts.length}\\n`));
    });
    assert.equal(unlabel(parts).join(''), text);
  });
  test('retryAfterMs honours Telegram, Discord and header hints, with a cap', () => {
    const h = (v?: string) => ({ headers: { get: () => v ?? null } });
    assert.equal(retryAfterMs(h(), { parameters: { retry_after: 3 } }), 3000);
    assert.equal(retryAfterMs(h(), { retry_after: 0.25 }), 250);
    assert.equal(retryAfterMs(h('2'), {}), 2000);
    assert.equal(retryAfterMs(h('99999'), {}), 15_000, 'capped');
    assert.equal(retryAfterMs(h(), {}), 1000, 'default');
    assert.equal(retryAfterMs(h('junk'), { retry_after: 'nope' }), 1000);
  });
});

// ---- Telegram ----------------------------------------------------------------------------------------------------------------

class FakeTelegram implements TelegramApi {
  sent: Array<{ method: string; params: any }> = [];
  async call(method: string, params: Record<string, unknown>) {
    this.sent.push({ method, params });
    return method === 'sendMessage' ? { message_id: 100 + this.sent.length } : true;
  }
}

describe('TelegramApprover shows long requests in full', () => {
  test('a 12,000-char payload arrives as ordered numbered parts, each within 4096 chars; the buttons are on the LAST part only; the end marker is visible', async () => {
    const api = new FakeTelegram();
    const ap = new TelegramApprover(api, 4242);
    const req = REQ(bigDetail(12_000));
    const ac = new AbortController();
    const p = ap.request(req, ac.signal);
    await sleep(20);
    const msgs = api.sent.filter((s) => s.method === 'sendMessage');
    assert.ok(msgs.length >= 3, `expected several parts, got ${msgs.length}`);
    assert.ok(msgs.every((m) => m.params.chat_id === 4242));
    assert.ok(msgs.every((m) => m.params.text.length <= TELEGRAM_CHUNK && m.params.text.length <= 4096));
    msgs.forEach((m, i) => assert.match(m.params.text, new RegExp(`^\\[Approval 11111111\\] part ${i + 1}/${msgs.length}\\n`)));
    assert.equal(msgs.slice(0, -1).every((m) => m.params.reply_markup === undefined), true, 'no buttons before the last part');
    assert.equal(msgs[msgs.length - 1].params.reply_markup.inline_keyboard[0].length, 2);
    const whole = unlabel(msgs.map((m) => m.params.text)).join('');
    assert.ok(whole.includes('END-OF-PAYLOAD-MARKER'), 'the end of the payload was delivered');
    assert.ok(whole.startsWith(describeRequest(req).slice(0, 200)));
    assert.match(whole, /Auto-deny at/);
    // The owner's click on the final message resolves it; the final message is the one edited.
    await ap.handleUpdate({ update_id: 1, callback_query: { id: 'cq', from: { id: 4242 }, data: `sc:a:${ID}`, message: { message_id: 100 + msgs.length, chat: { id: 4242 } } } });
    assert.equal(await p, 'approve');
    const edit = api.sent.find((s) => s.method === 'editMessageText')!;
    assert.match(edit.params.text, /APPROVED/);
  });
  test('a short request is still exactly one message, unlabelled (unchanged behaviour)', async () => {
    const api = new FakeTelegram();
    const ap = new TelegramApprover(api, 4242);
    const ac = new AbortController();
    const p = ap.request(REQ('return 1;'), ac.signal);
    await sleep(10);
    const msgs = api.sent.filter((s) => s.method === 'sendMessage');
    assert.equal(msgs.length, 1);
    assert.doesNotMatch(msgs[0].params.text, /part 1\/1/);
    assert.ok(msgs[0].params.reply_markup);
    ac.abort();
    assert.equal(await p, 'deny');
  });
});

// ---- Slack --------------------------------------------------------------------------------------------------------------------

class FakeSlack implements SlackApi {
  calls: Array<{ method: string; params: any }> = [];
  async call(method: string, params: Record<string, unknown>) {
    this.calls.push({ method, params });
    return { ok: true, channel: 'D0OWNERDM1', ts: `1700000000.00${this.calls.length}` };
  }
}

describe('SlackApprover shows long requests in full', () => {
  test('a 9,000-char payload is posted as ordered plain_text sections within the 3,000-char block cap; buttons on the LAST message only', async () => {
    const api = new FakeSlack();
    const ap = new SlackApprover(api, 'U0OWNER01');
    const req = REQ(bigDetail(9000));
    const p = ap.request(req, new AbortController().signal);
    await sleep(30);
    const posts = api.calls.filter((c) => c.method === 'chat.postMessage');
    assert.ok(posts.length >= 3, `expected several parts, got ${posts.length}`);
    assert.ok(posts.every((c) => c.params.channel === 'U0OWNER01'));
    const texts = posts.map((c) => c.params.blocks[0].text.text as string);
    assert.ok(texts.every((t) => t.length <= SLACK_CHUNK && t.length < 3000));
    assert.ok(posts.every((c) => c.params.blocks[0].text.type === 'plain_text'));
    posts.slice(0, -1).forEach((c, i) => {
      assert.equal(c.params.blocks.length, 1, 'no actions block before the last part');
      assert.match(c.params.text, new RegExp(`part ${i + 1}/${posts.length}`));
      assert.equal(c.params.mrkdwn, false);
    });
    const last = posts[posts.length - 1];
    assert.equal(last.params.blocks[1].type, 'actions');
    const whole = unlabel(texts).join('');
    assert.ok(whole.includes('END-OF-PAYLOAD-MARKER'));
    assert.ok(whole.startsWith(describeRequest(req).slice(0, 200)));
    // Only a click on the LAST (button) message counts.
    const lastTs = `1700000000.00${api.calls.length}`;
    const click = (ts: string) => ({ type: 'block_actions', user: { id: 'U0OWNER01' }, channel: { id: 'D0OWNERDM1' }, message: { ts }, actions: [{ action_id: 'sc_approve', value: `sc:a:${ID}` }] });
    await ap.handleInteraction(click('1700000000.001'));
    assert.equal(ap.pendingCount, 1, 'a click on an earlier part does nothing');
    await ap.handleInteraction(click(lastTs));
    assert.equal(await p, 'approve');
  });
});

// ---- Discord ------------------------------------------------------------------------------------------------------------------

class FakeDiscord implements DiscordApi {
  calls: Array<{ method: string; path: string; body: any }> = [];
  private n = 0;
  async call(method: any, p: string, body?: unknown): Promise<any> {
    this.calls.push({ method, path: p, body });
    if (p === '/users/@me/channels') return { id: '423456789012345678' };
    if (method === 'POST' && /^\/channels\/\d+\/messages$/.test(p)) return { id: `50000000000000000${++this.n}`, channel_id: p.split('/')[2] };
    return {};
  }
  messages() {
    return this.calls.filter((c) => c.method === 'POST' && /^\/channels\/\d+\/messages$/.test(c.path));
  }
}

describe('DiscordApprover shows long requests in full', () => {
  test('a 7,000-char payload is posted as ordered parts within 2000 chars, mentions off; components on the LAST message only', async () => {
    const api = new FakeDiscord();
    const ap = new DiscordApprover(api, '223456789012345678');
    const req = REQ(bigDetail(7000));
    const p = ap.request(req, new AbortController().signal);
    await sleep(30);
    const msgs = api.messages();
    assert.ok(msgs.length >= 4, `expected several parts, got ${msgs.length}`);
    assert.ok(msgs.every((m) => m.path === '/channels/423456789012345678/messages'));
    assert.ok(msgs.every((m) => m.body.content.length <= DISCORD_CHUNK && m.body.content.length <= 2000));
    assert.ok(msgs.every((m) => JSON.stringify(m.body.allowed_mentions) === '{"parse":[]}'));
    msgs.forEach((m, i) => assert.match(m.body.content, new RegExp(`^\\[Approval 11111111\\] part ${i + 1}/${msgs.length}\\n`)));
    assert.ok(msgs.slice(0, -1).every((m) => m.body.components === undefined), 'no buttons before the last part');
    assert.equal(msgs[msgs.length - 1].body.components[0].components.length, 2);
    const whole = unlabel(msgs.map((m) => m.body.content)).join('');
    assert.ok(whole.includes('END-OF-PAYLOAD-MARKER'));
    assert.ok(whole.startsWith(describeRequest(req).slice(0, 200)));
    // Only the button message resolves: a click "on" an earlier part is refused.
    const lastId = `50000000000000000${msgs.length}`;
    const click = (messageId: string) => ({ type: 3, channel_id: '423456789012345678', user: { id: '223456789012345678' }, message: { id: messageId }, data: { custom_id: `sc:a:${ID}` } });
    assert.equal(ap.handleInteraction(click('500000000000000001'))!.data!.content, 'Not authorised.');
    assert.equal(ap.pendingCount, 1);
    assert.equal(ap.handleInteraction(click(lastId))!.type, 7);
    assert.equal(await p, 'approve');
  });
});

// ---- WhatsApp, Signal/email (reply codes) ------------------------------------------------------------------------------------

describe('WhatsApp and code-based approvers (Signal, email) show long requests in full', () => {
  test('WhatsApp: ordered text parts within 4096 chars, then the buttons', async () => {
    const texts: string[] = [];
    const buttons: string[] = [];
    const api: WhatsAppApi = {
      sendText: async (_to: string, t: string) => { texts.push(t); },
      sendButtons: async (_to: string, body: string) => { buttons.push(body); },
    };
    const ap = new WhatsAppApprover(api, '15551234567');
    const ac = new AbortController();
    const p = ap.request(REQ(bigDetail(9000)), ac.signal);
    await sleep(30);
    assert.ok(texts.length >= 3);
    assert.ok(texts.every((t) => t.length <= 4096));
    assert.equal(buttons.length, 1, 'buttons once, after all parts');
    assert.ok(unlabel(texts).join('').includes('END-OF-PAYLOAD-MARKER'));
    ac.abort();
    assert.equal(await p, 'deny');
  });
  test('CodeApprover (Signal/email): every part is sent; the reply code appears only in the last one', async () => {
    const sent: Array<{ text: string; subject: string }> = [];
    const ap = new CodeApprover('signal', async (text, subject) => { sent.push({ text, subject }); }, 3500);
    const ac = new AbortController();
    const p = ap.request(REQ(bigDetail(9000)), ac.signal);
    await sleep(30);
    assert.ok(sent.length >= 3);
    assert.ok(sent.every((s) => s.text.length <= 3500));
    sent.slice(0, -1).forEach((s) => assert.doesNotMatch(s.text, /Reply "yes/));
    assert.match(sent[sent.length - 1].text, /Reply "yes [A-Z2-9]{6}" to approve/);
    sent.forEach((s, i) => assert.match(s.subject, new RegExp(`\\(part ${i + 1}/${sent.length}\\)$`)));
    assert.ok(unlabel(sent.map((s) => s.text)).join('').includes('END-OF-PAYLOAD-MARKER'));
    const code = /yes ([A-Z2-9]{6})/.exec(sent[sent.length - 1].text)![1];
    assert.equal(ap.handleReply(`yes ${code}`, true), 'answered');
    assert.equal(await p, 'approve');
  });
});

// ---- rate limits while sending several parts ---------------------------------------------------------------------------------

describe('API clients retry a 429 (rate limit) as the platform asks, so multi-part requests still arrive', () => {
  const startFake = (handler: (n: number, req: http.IncomingMessage, res: http.ServerResponse) => void) =>
    new Promise<{ base: string; hits: () => number; close: () => Promise<void> }>((resolve) => {
      let n = 0;
      const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => handler(++n, req, res));
      });
      server.listen(0, '127.0.0.1', () => resolve({ base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits: () => n, close: () => new Promise<void>((r) => { server.close(() => r()); server.closeAllConnections(); }) }));
    });
  const SLACK_TOKEN = 'xo' + 'xb-1111111111-SLACKTOKENSENTINEL9999';
  const DISCORD_TOKEN = 'MTAwMDAwMDAwMDAwMDAwMDAwMA.GabcDE.DISCORDTOKENSENTINEL0123456789ab';
  const TG_TOKEN = '123456:' + 'A'.repeat(35);

  test('Slack: 429 with Retry-After then 200 succeeds; a 429 that never clears is an error after the retry budget', async () => {
    const fake = await startFake((n, _req, res) => {
      if (n === 1) {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0' });
        return res.end(JSON.stringify({ ok: false, error: 'ratelimited' }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, ts: '1.2' }));
    });
    try {
      const r = await new FetchSlackApi(SLACK_TOKEN, fake.base).call('chat.postMessage', { channel: 'U1', text: 'x' });
      assert.equal(r.ts, '1.2');
      assert.equal(fake.hits(), 2);
    } finally {
      await fake.close();
    }
    const always = await startFake((_n, _req, res) => {
      res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0' });
      res.end(JSON.stringify({ ok: false, error: 'ratelimited' }));
    });
    try {
      await assert.rejects(new FetchSlackApi(SLACK_TOKEN, always.base).call('chat.postMessage', { channel: 'U1', text: 'x' }), /HTTP 429/);
      assert.equal(always.hits(), 4, '1 try + 3 retries');
    } finally {
      await always.close();
    }
  });
  test('Discord: 429 with retry_after in the body then 200 succeeds', async () => {
    const fake = await startFake((n, _req, res) => {
      if (n === 1) {
        res.writeHead(429, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ message: 'You are being rate limited.', retry_after: 0.01, global: false }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: '500000000000000001', channel_id: '1' }));
    });
    try {
      const r = await new FetchDiscordApi(DISCORD_TOKEN, fake.base).call('POST', '/channels/1/messages', { content: 'x' });
      assert.equal(r.id, '500000000000000001');
      assert.equal(fake.hits(), 2);
    } finally {
      await fake.close();
    }
  });
  test('Telegram: 429 with parameters.retry_after then 200 succeeds', async () => {
    const fake = await startFake((n, _req, res) => {
      if (n === 1) {
        res.writeHead(429, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: false, error_code: 429, description: 'Too Many Requests: retry after 0', parameters: { retry_after: 0 } }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, result: { message_id: 9 } }));
    });
    try {
      const r = await new FetchTelegramApi(TG_TOKEN, fake.base).call('sendMessage', { chat_id: 1, text: 'x' });
      assert.equal(r.message_id, 9);
      assert.equal(fake.hits(), 2);
    } finally {
      await fake.close();
    }
  });
});
