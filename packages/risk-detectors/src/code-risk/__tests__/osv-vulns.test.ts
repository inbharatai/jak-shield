/**
 * OSV.dev live CVE-feed tests — no network (injectable fetch returns canned
 * OSV JSON so the parsing, severity mapping, citation, and honest-fail are
 * exercised deterministically).
 */
import { describe, it, expect, beforeEach } from 'vitest';
import {
  extractNpmDeps,
  parseOsvResponse,
  createOsvClient,
  dependencyVulnerabilitySignals,
  osvEnabled,
} from '../osv-vulns.js';

beforeEach(() => {
  // OSV is on by default; tests run no network (injectable fetch).
  delete process.env.SHIELD_OSV_ENABLE;
});

describe('extractNpmDeps', () => {
  it('collects pinned deps across dependency blocks, dropping ranges', () => {
    const content = JSON.stringify({
      dependencies: { express: '^4.17.0', lodash: '4.17.21' },
      devDependencies: { jest: '29.0.0', typescript: '*' },
    });
    const deps = extractNpmDeps(content);
    const names = deps.map((d) => `${d.name}@${d.version}`).sort();
    expect(names).toEqual(['express@4.17.0', 'jest@29.0.0', 'lodash@4.17.21']);
    // typescript "*" was dropped (unpinned range).
    expect(deps.find((d) => d.name === 'typescript')).toBeUndefined();
  });

  it('drops git/file/http/workspace refs', () => {
    const deps = extractNpmDeps(JSON.stringify({ dependencies: { 'a': 'git+https://github.com/x/a.git', 'b': 'file:../b' } }));
    expect(deps).toHaveLength(0);
  });

  it('returns [] for non-JSON code', () => {
    expect(extractNpmDeps('const x = 1;')).toEqual([]);
  });
});

describe('parseOsvResponse', () => {
  it('normalizes vulns + computes base score from a CVSS vector', () => {
    const v = parseOsvResponse({
      vulns: [
        { id: 'GHSA-1', summary: 'x', database_specific: { severity: 'HIGH' } },
        { id: 'CVE-2024-2', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] },
      ],
    });
    expect(v).toHaveLength(2);
    expect(v[0]!.severity).toBe('HIGH'); // lifted from database_specific.severity
    expect(v[1]!.cvssScore).toBeCloseTo(9.8, 1); // computed from the vector
    expect(v[1]!.severity).toBe('CRITICAL'); // bucketed from the computed score
  });

  it('returns null for a malformed CVSS vector', () => {
    const v = parseOsvResponse({ vulns: [{ id: 'X', severity: [{ type: 'CVSS_V3', score: 'not-a-vector' }] }] });
    expect(v[0]!.cvssScore).toBeUndefined();
    expect(v[0]!.severity).toBeUndefined();
  });

  it('returns [] when no vulns', () => {
    expect(parseOsvResponse({})).toEqual([]);
    expect(parseOsvResponse({ vulns: [] })).toEqual([]);
  });
});

describe('createOsvClient + dependencyVulnerabilitySignals', () => {
  function fakeFetch(responses: Record<string, any>) {
    return (async (url: string | URL | Request, init?: any) => {
      const body = JSON.parse(init?.body ?? '{}');
      const key = `${body.package?.ecosystem}:${body.package?.name}:${body.version}`;
      const payload = responses[key];
      if (!payload) return new Response(JSON.stringify({}), { status: 200 });
      return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof globalThis.fetch;
  }

  it('emits a cited, severity-scaled signal for a vulnerable dep', async () => {
    const content = JSON.stringify({ dependencies: { express: '4.17.0' } });
    const sigs = await dependencyVulnerabilitySignals(content, {
      fetchImpl: fakeFetch({ 'npm:express:4.17.0': { vulns: [{ id: 'GHSA-HIGH-1', database_specific: { severity: 'HIGH' } }] } }),
    });
    expect(sigs).toHaveLength(1);
    expect(sigs[0]!.source).toBe('code-risk:dependency-vulnerability');
    expect(sigs[0]!.weight).toBe(0.85); // HIGH
    expect(sigs[0]!.citation).toBe('https://osv.dev/vulnerability/GHSA-HIGH-1');
    expect(sigs[0]!.sample).toBe('GHSA-HIGH-1');
  });

  it('emits NO signal for a dep with no vulns (honest: never "verified safe")', async () => {
    const content = JSON.stringify({ dependencies: { lodash: '4.17.21' } });
    const sigs = await dependencyVulnerabilitySignals(content, {
      fetchImpl: fakeFetch({ 'npm:lodash:4.17.21': { vulns: [] } }),
    });
    expect(sigs).toHaveLength(0);
  });

  it('honest-fails to null on a non-2xx (no signal, no throw)', async () => {
    const content = JSON.stringify({ dependencies: { x: '1.0.0' } });
    const fetchImpl = (async () => new Response('err', { status: 500 })) as typeof globalThis.fetch;
    const sigs = await dependencyVulnerabilitySignals(content, { fetchImpl });
    expect(sigs).toEqual([]);
  });

  it('caches: a second query for the same dep does not re-fetch', async () => {
    let calls = 0;
    const fetchImpl = (async (_url: string, init: any) => {
      calls++;
      JSON.parse(init.body as string); // assert request body is valid JSON
      return new Response(JSON.stringify({ vulns: [{ id: 'GHSA-X', database_specific: { severity: 'MODERATE' } }] }), { status: 200 });
    }) as typeof globalThis.fetch;
    const client = createOsvClient({ fetchImpl });
    await client.queryOne({ name: 'a', version: '1.0.0', ecosystem: 'npm' });
    await client.queryOne({ name: 'a', version: '1.0.0', ecosystem: 'npm' });
    expect(calls).toBe(1);
  });

  it('respects SHIELD_OSV_ENABLE=0 (no fetch, no signals)', async () => {
    process.env.SHIELD_OSV_ENABLE = '0';
    expect(osvEnabled()).toBe(false);
    let called = false;
    const sigs = await dependencyVulnerabilitySignals(JSON.stringify({ dependencies: { a: '1.0.0' } }), {
      fetchImpl: (async () => { called = true; return new Response('{}'); }) as typeof globalThis.fetch,
    });
    expect(sigs).toEqual([]);
    expect(called).toBe(false);
    delete process.env.SHIELD_OSV_ENABLE;
  });
});