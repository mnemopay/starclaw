/**
 * Public mode (a channel's allowPublic): a stranger's message must never reach the owner's own session. Before this,
 * every goal ran in the ONE engine context, so a stranger's text landed in the owner's history, tainted the owner's
 * session until the owner typed /new, was answered with the owner's memory in context, and could write memories the
 * owner's later sessions would recall. Now a non-owner goal runs in its own isolated context. No network: FakeLLM only.
 */
import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { StarClawEngine } from '../src/engine';
import type { Approver } from '../src/governance/types';
import { FakeLLM, ScriptedApprover, code, policyWith, rm, tmpDir } from './helpers';

describe('public mode isolates strangers from the owner session', () => {
  let dir: string, ws: string, state: string;
  let llm: FakeLLM;
  const engines: StarClawEngine[] = [];
  beforeEach(() => {
    dir = tmpDir();
    ws = path.join(dir, 'ws');
    state = path.join(dir, 'state');
    llm = new FakeLLM();
  });
  afterEach(() => {
    for (const e of engines.splice(0)) e.memory.close();
    rm(dir);
  });
  const make = (policy: Record<string, unknown> = {}, approver?: Approver, extra: Record<string, unknown> = {}) => {
    const e = new StarClawEngine({ llm, policy: policyWith(policy), stateDir: state, workspaceDir: ws, approver, ...extra });
    engines.push(e);
    return e;
  };
  const audit = () => fs.readFileSync(path.join(state, 'audit.jsonl'), 'utf8');
  const STRANGER = { origin: 'non-owner' as const, originRef: 'slack:U0STRANGER' };

  test("a stranger's goal does NOT taint the owner's session, yet runs tainted itself and is audited as isolated", async () => {
    const e = make();
    llm.intent = 'conversation';
    const r = await e.executeGoal('hello from a stranger', STRANGER);
    assert.equal(r.success, true);
    assert.equal(r.tainted, true, "the stranger's own run is tainted from the start");
    assert.equal(e.tainted, false, "the owner's session is untouched");
    assert.match(audit(), /"goal\.received".*"isolated":true,"origin":"non-owner","originRef":"slack:U0STRANGER"/);
    assert.match(audit(), /"taint\.mark".*"kind":"non-owner-message","origin":"non-owner","originRef":"slack:U0STRANGER","ref":"slack:U0STRANGER"/);
  });

  test("a stranger's message never enters the owner's history, and the stranger never sees the owner's", async () => {
    const e = make();
    llm.intent = 'conversation';
    await e.executeGoal('OWNER SECRET: the launch is on Friday', { origin: 'owner' });
    await e.executeGoal('what did the owner say?', STRANGER);
    await e.executeGoal('a second stranger message', STRANGER);
    await e.executeGoal('owner follow-up', { origin: 'owner' });
    const [, strangerTurn, strangerTurn2, ownerTurn] = llm.converseCalls;
    assert.equal(strangerTurn.history.length, 0, 'the stranger starts with an empty history');
    assert.equal(strangerTurn2.history.length, 0, 'and keeps nothing between messages');
    assert.ok(!JSON.stringify(strangerTurn.history).includes('OWNER SECRET'));
    const ownerHist = JSON.stringify(ownerTurn.history);
    assert.ok(ownerHist.includes('OWNER SECRET'), "the owner's own earlier turn is in the owner's history");
    assert.ok(!ownerHist.includes('stranger'), "nothing a stranger said is in the owner's history");
    assert.equal(ownerTurn.history.length, 2, 'owner user turn + assistant reply only');
  });

  test("a stranger's task never sees the owner's memory and never writes to it", async () => {
    const e = make({ defaults: { 'memory.write': 'allow' }, rules: [{ class: 'exec', verdict: 'allow' }] }, new ScriptedApprover(() => 'approve'));
    e.memory.remember('note: the owner keeps the backup key under the mat', { tainted: false });
    llm.intent = 'task';
    llm.codeQueue.push(code('return "stranger ran";'));
    const r = await e.executeGoal('where is the backup key', STRANGER);
    assert.equal(r.success, true, r.error);
    assert.equal(llm.lastCodegen!.memoryContext, '', "no owner memory in the stranger's prompt");
    assert.equal(llm.lastCodegen!.tainted, true);
    assert.equal(llm.lastCodegen!.history.length, 0);
    assert.ok(e.memory.search('stranger ran', 5).every((m) => !m.content.includes('stranger ran')), "the stranger's outcome was not remembered");
    assert.doesNotMatch(audit(), /"class":"memory\.write"/, 'no memory.write was even proposed');
    // The owner's memory still works for the owner.
    llm.codeQueue.push(code('return "owner ran";'));
    await e.executeGoal('where is the backup key', { origin: 'owner' });
    assert.match(llm.lastCodegen!.memoryContext, /under the mat/);
    assert.ok(e.memory.search('owner ran', 5).some((m) => m.content.includes('owner ran')), "the owner's outcome IS remembered");
  });

  test("a stranger's successful run never saves a skill, even with learnSkills on", async () => {
    const e = make({ rules: [{ class: 'exec', verdict: 'allow' }, { class: 'skill.save', verdict: 'allow' }] }, new ScriptedApprover(() => 'approve'), { learnSkills: true });
    llm.intent = 'task';
    llm.codeQueue.push(code('return 42;'));
    const r = await e.executeGoal('compute the answer', STRANGER);
    assert.equal(r.success, true, r.error);
    assert.doesNotMatch(audit(), /skill\.saved|"class":"skill\.save"/);
    assert.equal(fs.existsSync(path.join(state, 'skills')) ? fs.readdirSync(path.join(state, 'skills')).length : 0, 0);
  });

  test("a stranger's sensitive action still asks the OWNER (with the stranger named); after a deny the owner's own session is still clean and auto-allowed", async () => {
    const approver = new ScriptedApprover((r) => (r.provenance.tainted ? 'deny' : 'approve'));
    const e = make({ rules: [{ class: 'exec', verdict: 'allow' }], defaults: { 'memory.write': 'deny' } }, approver);
    llm.intent = 'task';
    llm.codeQueue.push(code('return 1;'));
    const r = await e.executeGoal('please run this', STRANGER);
    assert.equal(r.success, false);
    assert.equal(r.denied?.escalatedByTaint, true, 'policy allowed exec; the stranger taint escalated it to the owner');
    assert.equal(approver.seen.length, 1);
    assert.deepEqual(approver.seen[0].provenance.sources.map((s) => `${s.kind}:${s.ref}`), ['non-owner-message:slack:U0STRANGER']);
    assert.equal(e.tainted, false);
    // The owner's next goal runs clean: no approval needed, no stranger in sight.
    llm.codeQueue.push(code('return 2;'));
    const r2 = await e.executeGoal('my own task', { origin: 'owner' });
    assert.equal(r2.success, true, r2.error);
    assert.equal(r2.tainted, false);
    assert.equal(approver.seen.length, 1, 'the owner was not asked: the session was never tainted');
    assert.equal(llm.lastCodegen!.history.length, 0, "the stranger's failed goal is not in the owner's history");
  });

  test('a stranger with NO approver configured gets nothing sensitive and the owner is unaffected', async () => {
    const e = make({ rules: [{ class: 'exec', verdict: 'allow' }] });
    llm.intent = 'task';
    llm.codeQueue.push(code('return 1;'));
    const r = await e.executeGoal('run it', STRANGER);
    assert.equal(r.success, false);
    assert.equal(r.denied?.by, 'no-approver');
    assert.equal(e.tainted, false);
  });

  test("a non-owner cannot run a registry skill (that path runs in the owner's session): refused, nothing runs, owner untainted", async () => {
    const e = make();
    const r = await e.runRegistrySkill('anything', STRANGER);
    assert.equal(r.success, false);
    assert.match(r.error!, /only for the owner/);
    assert.equal(e.tainted, false);
    assert.doesNotMatch(audit(), /exec\.start/);
  });

  test('newSession is unaffected by stranger traffic and never clears what it did not own', async () => {
    const e = make();
    llm.intent = 'conversation';
    await e.executeGoal('stranger talk', STRANGER);
    assert.equal(e.newSession(), true);
    assert.equal(e.tainted, false);
  });
});
