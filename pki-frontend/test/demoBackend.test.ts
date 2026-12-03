/*******************************************************************************
 * Copyright (C) 2025, Leo Galambos
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * 3. All advertising materials mentioning features or use of this software must
 *    display the following acknowledgement:
 *    This product includes software developed by the Egothor project.
 *
 * 4. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 ******************************************************************************/

import { describe, expect, it } from 'vitest';
import { createDemoTransport } from '@/demo/demoBackend';
import { discoverableOperations, type DemoRole } from '@/demo/roles';
import type { TransportResponse } from '@/api/transport';
import { OPERATIONS } from '@/api/operationCatalog';
import { decodeProfileDocument, encodeProfileDocument, prepareProfileDocument } from '@/api/certificateProfileDocument';

function backend(role: DemoRole) {
  const t = createDemoTransport(() => role);
  return {
    get: (path: string) => t({ method: 'GET', path, headers: {} }),
    post: (path: string, body: unknown) =>
      t({ method: 'POST', path, headers: {}, body: JSON.stringify(body) }),
  };
}

function parse(res: TransportResponse): Record<string, unknown> {
  return JSON.parse(res.body) as Record<string, unknown>;
}

describe('demo backend', () => {
  it('inspects seed documents and retains revisions registered through durable requests', async () => {
    const b = backend('ADMINISTRATOR');
    const profileId = 'tls-server-v3';
    const inspect = async (profileVersion: number) => b.post('/admin/v1/operations/profile.inspect', {
      version: 1, authorityId: 'ca-root-01', arguments: { profileId, profileVersion },
    });
    const old = parse(await inspect(3)).result as { document: string };
    const previous = decodeProfileDocument(old.document);
    expect(previous).toMatchObject({ profileId, profileVersion: 3, displayName: 'TLS server certificate' });
    const revision = { ...previous, profileVersion: 4, displayName: 'Updated demo certificate profile' };
    const intent = {
      version: 1, requestId: 'profile-revision', operation: 'profile.register',
      arguments: { document: prepareProfileDocument(encodeProfileDocument(revision)), derivePolicyCommitment: true },
    };
    expect((await b.post('/admin/v1/requests', intent)).status).toBe(202);
    const completed = parse(await b.get('/admin/v1/requests/profile-revision')).result;
    expect(completed).toMatchObject({ state: 'SUCCEEDED', result: { profileId, profileVersion: 4 } });

    const current = decodeProfileDocument((parse(await inspect(4)).result as { document: string }).document);
    expect(current).toMatchObject({ profileVersion: 4, displayName: revision.displayName });
    expect(current.confirmationPolicy).toHaveProperty('policyCommitment', expect.stringMatching(/^[0-9a-f]{64}$/));
    expect((parse(await inspect(3)).result as { document: string }).document).toBe(old.document);
    expect((await inspect(5)).status).toBe(404);
    const listed = parse(await b.post('/admin/v1/operations/profile.list', {
      version: 1, authorityId: 'ca-root-01', arguments: { profileId },
    })).result as { activeVersion: number; versions: { profileVersion: number }[] };
    expect(listed.activeVersion).toBe(4);
    expect(listed.versions.map(row => row.profileVersion)).toEqual([3, 4]);
    expect(listed.versions[0]).not.toHaveProperty('document');

    const conflicting = { ...revision, displayName: 'Conflicting demo edit' };
    const rejected = await b.post('/admin/v1/operations/profile.register', {
      version: 1, arguments: { document: prepareProfileDocument(encodeProfileDocument(conflicting)), derivePolicyCommitment: true },
    });
    expect(rejected.status).toBe(409);
    expect(parse(rejected)).toMatchObject({ failure: { code: 'PROFILE_VERSION_CONFLICT' } });
  });

  it('serves realm metadata', async () => {
    const res = await backend('ADMINISTRATOR').get('/admin/v1/realm');
    expect(res.status).toBe(200);
    expect(parse(res)).toMatchObject({ version: 1, operation: 'realm.inspect', status: 'SUCCEEDED', failure: null, result: { realmId: 'demo' } });
  });

  it('filters the operation catalog by persona', async () => {
    const admin = parse(await backend('ADMINISTRATOR').get('/admin/v1/operations'))['result'] as Record<string, unknown>;
    const expected = OPERATIONS.filter((operation) => operation.available).map((operation) => operation.id).sort();
    expect((admin['operations'] as { operation: string }[]).map((operation) => operation.operation).sort()).toEqual(expected);
    expect(admin['count']).toBe(expected.length);

    const publicUser = parse(await backend('PUBLIC_USER').get('/admin/v1/operations'))['result'] as Record<string, unknown>;
    expect(publicUser['count']).toBe(discoverableOperations('PUBLIC_USER').length);
    expect(publicUser['count']).toBeLessThan(10);

    const auditor = parse(await backend('AUDITOR').get('/admin/v1/operations'))['result'] as Record<string, unknown>;
    expect(auditor['count']).toBe(discoverableOperations('AUDITOR').length);
  });

  it('denies an operation the persona cannot invoke (403)', async () => {
    const res = await backend('PUBLIC_USER').post('/admin/v1/operations/ca.create', {
      version: 1,
      arguments: { formatId: 'f', subjectRef: 's', profileId: 'p', keyRef: 'k' },
    });
    expect(res.status).toBe(403);
    const env = parse(res);
    expect(env['status']).toBe('FAILED');
    expect((env['failure'] as Record<string, unknown>)['code']).toBe('AUTHORIZATION_DENIED');
  });

  it('requires approval for HIGH_RISK operations, then accepts signing with an approval id', async () => {
    const b = backend('ADMINISTRATOR');
    const args = { version: 1, authorityId: 'x', arguments: { formatId: 'f', subjectRef: 's', profileId: 'p', keyRef: 'k' } };
    const first = await b.post('/admin/v1/operations/ca.create', args);
    expect(first.status).toBe(409);
    expect(parse(first)['status']).toBe('APPROVAL_REQUIRED');
    expect((parse(first)['result'] as Record<string, unknown>)['operationCommitment']).toBeTruthy();

    const second = await b.post('/admin/v1/operations/ca.create', { ...args, approvalId: 'ap-1' });
    expect(second.status).toBe(202);
    expect(parse(second)['status']).toBe('PENDING');
    const receipt = parse(second)['result'] as { operationId: string };
    const polled = await b.get(`/admin/v1/signing-operations/${receipt.operationId}`);
    expect(polled.status).toBe(200);
    expect(parse(polled)['result']).toMatchObject({ operationId: receipt.operationId, kind: 'CA', encoding: 'DER' });
    expect(parse(polled)['result']).not.toHaveProperty('completed');
  });

  it('returns seeded records for list operations', async () => {
    const res = await backend('ADMINISTRATOR').post('/admin/v1/operations/ca.list', {
      version: 1,
      arguments: { limit: 50 },
    });
    expect(res.status).toBe(200);
    const result = parse(res)['result'] as Record<string, unknown>;
    expect(Array.isArray(result['authorities'])).toBe(true);
    expect((result['authorities'] as unknown[]).length).toBeGreaterThan(0);
  });
});

it('retains a durable CA intent and executes only after an explicit linked approval', async () => {
  const b = backend('ADMINISTRATOR');
  const intent = { version: 1, requestId: 'durable-demo', operation: 'ca.create', arguments: { formatId: 'x509', subjectRef: 'CN=Durable Demo', profileId: 'root-ca', keyRef: 'demo:root' } };
  const accepted = await b.post('/admin/v1/requests', intent);
  expect(accepted.status).toBe(202);
  const waiting = parse(accepted).result as Record<string, unknown>;
  expect(waiting.state).toBe('WAITING_APPROVAL');
  expect((parse(await b.get('/admin/v1/requests/durable-demo')).result as Record<string, unknown>).state).toBe('WAITING_APPROVAL');
  await b.post('/admin/v1/operations/security.approval.approve', { version: 1, arguments: { approvalId: waiting.approvalId, justification: 'Explicit root decision' } });
  const completed = parse(await b.get('/admin/v1/requests/durable-demo')).result as Record<string, unknown>;
  expect(completed.state).toBe('SUCCEEDED');
  expect(completed.result).toBeDefined();
  const listed = (parse(await b.get('/admin/v1/requests')).result as { requests: Record<string, unknown>[] }).requests[0]!;
  expect(listed.target).toBeUndefined();
  expect((parse(await b.post('/admin/v1/requests', intent)).result as Record<string, unknown>).requestId).toBe('durable-demo');
});
