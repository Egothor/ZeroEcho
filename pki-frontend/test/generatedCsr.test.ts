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

import { afterEach, expect, it, vi } from 'vitest';
import { generatedCsrPath, listGeneratedCsrIntake, listGeneratedCsrProfiles, listGeneratedCsrTargets, listOwnedGeneratedCsrs, listPendingGeneratedCsrs, readGeneratedCsrSelection, readGeneratedCsrStatus, reportGeneratedCsrKeyLoss, submitGeneratedCsr } from '@/api/generatedCsr';
import { resetTransport, setTransport } from '@/api/transport';

afterEach(resetTransport);
const requests = { version: 1, requestId: 'request-1', authorityId: 'ca:1', profileId: 'leaf', policyCommitment: 'v1',
  subject: 'CN=Example', sans: [], passphrase: 'fixture passphrase', keys: [{ role: 'primary', algorithm: 'future', signature: 'sig', parameters: { bits: 3072 } }] } as const;

it('reads eligible authorities, rejects invalid data, and keeps an empty target list empty', async () => {
  const mock = vi.fn().mockResolvedValueOnce({ status: 200, body: JSON.stringify({ result: { authorities: [] } }), headers: {} })
    .mockResolvedValueOnce({ status: 200, body: JSON.stringify({ authorities: [{ authorityId: 'ca:1', profiles: [{ profileId: 'leaf' }] }] }), headers: {} })
    .mockResolvedValueOnce({ status: 200, body: '{}', headers: {} });
  setTransport(mock);
  await expect(listGeneratedCsrTargets()).resolves.toEqual({ authorities: [] });
  await expect(listGeneratedCsrTargets()).resolves.toMatchObject({ authorities: [{ authorityId: 'ca:1' }] });
  await expect(listGeneratedCsrTargets()).rejects.toThrow();
});

it('loads algorithms scoped to a receiving authority and profile and rejects ambiguous options', async () => {
  const role = { role: 'primary', algorithms: [{ algorithm: 'provider:future', signatures: [{ id: 'sig' }], parameters: [] }] };
  const mock = vi.fn().mockResolvedValueOnce({ status: 200, body: JSON.stringify({ policyCommitment: 'v1', roles: [role], sanTypes: [] }), headers: {} })
    .mockResolvedValueOnce({ status: 200, body: JSON.stringify({ policyCommitment: 'v1', roles: [role, role], sanTypes: [] }), headers: {} });
  setTransport(mock);
  const controller = new AbortController();
  await expect(readGeneratedCsrSelection('ca:1', 'leaf', controller.signal)).resolves.toMatchObject({ roles: [role] });
  expect(mock.mock.calls[0]?.[0]).toMatchObject({ query: { authorityId: 'ca:1', profileId: 'leaf' }, signal: controller.signal });
  await expect(readGeneratedCsrSelection('ca:1', 'leaf')).rejects.toThrow('ambiguous');
});

it('accepts only immediate results for the same request and exact key roles', async () => {
  const keyExports = [{ role: 'primary', encryptedText: 'encrypted' }];
  const mock = vi.fn().mockResolvedValueOnce({ status: 202, body: JSON.stringify({ requestId: 'request-1', submissionId: 'csr:1', keyExports }), headers: {} })
    .mockResolvedValueOnce({ status: 202, body: JSON.stringify({ requestId: 'request-2', submissionId: 'csr:2', keyExports }), headers: {} })
    .mockResolvedValueOnce({ status: 202, body: JSON.stringify({ requestId: 'request-1', submissionId: 'csr:1', keyExports: [{ ...keyExports[0], role: 'alternative' }] }), headers: {} });
  setTransport(mock);
  await expect(submitGeneratedCsr(requests)).resolves.toEqual({ requestId: 'request-1', submissionId: 'csr:1', keyExports });
  expect(JSON.parse(mock.mock.calls[0]?.[0].body)).toEqual(requests);
  await expect(submitGeneratedCsr(requests)).rejects.toThrow('does not match');
  await expect(submitGeneratedCsr(requests)).rejects.toThrow('does not match');
});

it('reads an issue receipt without exposing key export fields and rejects a different request identity', async () => {
  const receipt = { requestId: 'request-1', submissionId: 'csr:scoped', authorityId: 'ca:1', profileId: 'leaf',
    state: 'ISSUED', credentialId: 'leaf:1', issuerId: 'issuer:1', pathId: 'path:1' };
  const mock = vi.fn().mockResolvedValue({ status: 200, headers: {}, body: JSON.stringify({ result: { ...receipt, keyExports: ['ignored'] } }) });
  setTransport(mock);
  await expect(readGeneratedCsrStatus('request-1')).resolves.toEqual(receipt);
  await expect(readGeneratedCsrStatus('request-2')).rejects.toThrow('does not match');
  expect(mock.mock.calls[0]?.[0]).toMatchObject({ method: 'GET', path: '/admin/v1/generated-csr/request-1' });
  expect(generatedCsrPath('request: scoped')).toBe('/requests/generated/request%3A%20scoped');
});

it('sends only the report version and validates key loss outcomes', async () => {
  const mock = vi.fn().mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ outcome: 'BLOCKED' }) })
    .mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ result: { outcome: 'ISSUANCE_STARTED' } }) })
    .mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ outcome: 'UNKNOWN' }) });
  setTransport(mock);
  await expect(reportGeneratedCsrKeyLoss('request-1')).resolves.toEqual({ outcome: 'BLOCKED' });
  expect(mock.mock.calls[0]?.[0]).toMatchObject({ method: 'POST', path: '/admin/v1/generated-csr/request-1/key-loss', body: '{"version":1}' });
  await expect(reportGeneratedCsrKeyLoss('request-1')).resolves.toEqual({ outcome: 'ISSUANCE_STARTED' });
  await expect(reportGeneratedCsrKeyLoss('request-1')).rejects.toThrow();
});

it('passes catalog cursors through and refuses an unrelated profile page', async () => {
  const mock = vi.fn().mockResolvedValueOnce({ status: 200, headers: {},
    body: JSON.stringify({ authorities: [], nextAuthorityId: 'ca:2' }) })
    .mockResolvedValueOnce({ status: 200, headers: {},
      body: JSON.stringify({ authorities: [{ authorityId: 'ca:1', profiles: [{ profileId: 'leaf' }] }] }) })
    .mockResolvedValueOnce({ status: 200, headers: {},
      body: JSON.stringify({ authorities: [{ authorityId: 'ca:2', profiles: [] }] }) });
  setTransport(mock);
  await expect(listGeneratedCsrTargets(undefined, 'ca:1')).resolves.toEqual({ authorities: [], nextAuthorityId: 'ca:2' });
  await expect(listGeneratedCsrProfiles('ca:1', 'earlier')).resolves.toMatchObject({ profiles: [{ profileId: 'leaf' }] });
  await expect(listGeneratedCsrProfiles('ca:1', 'earlier')).rejects.toThrow('does not match');
  expect(mock.mock.calls[0]?.[0]).toMatchObject({ query: { afterAuthorityId: 'ca:1' } });
  expect(mock.mock.calls[1]?.[0]).toMatchObject({ query: { authorityId: 'ca:1', afterProfileId: 'earlier' } });
});

it('accepts only scoped generated intake rows and advancing cursors', async () => {
  const valid = { submissionId: 'gcsr:' + 'b'.repeat(64), authorityId: 'ca:1', profileId: 'leaf', createdAt: '2026-12-04T00:00:00Z' };
  const mock = vi.fn().mockResolvedValueOnce({ status: 200, headers: {},
    body: JSON.stringify({ result: { submissions: [valid], next: 'next-id' } }) })
    .mockResolvedValueOnce({ status: 200, headers: {},
      body: JSON.stringify({ result: { submissions: [{ ...valid, authorityId: 'ca:2' }] } }) });
  setTransport(mock);
  await expect(listGeneratedCsrIntake('ca:1', 'prev-id')).resolves.toEqual({ submissions: [valid], next: 'next-id' });
  await expect(listGeneratedCsrIntake('ca:1')).rejects.toThrow('receiving authority');
  expect(mock.mock.calls[0]?.[0]).toMatchObject({ query: { authorityId: 'ca:1', after: 'prev-id' }, path: '/admin/v1/generated-csr/intake' });
});

it('reads owner history, including an empty final page, and rejects a repeated cursor', async () => {
  const row = { requestId: 'request-1', profileId: 'vpn-client', createdAt: '2026-12-04T00:00:00Z' };
  const mock = vi.fn().mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ requests: [row], next: 'cursor' }) })
    .mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ requests: [] }) })
    .mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ requests: [], next: 'cursor' }) });
  setTransport(mock);
  await expect(listOwnedGeneratedCsrs()).resolves.toEqual({ requests: [row], next: 'cursor' });
  await expect(listOwnedGeneratedCsrs('cursor')).resolves.toEqual({ requests: [] });
  await expect(listOwnedGeneratedCsrs('cursor')).rejects.toThrow('cursor did not advance');
  expect(mock.mock.calls[1]?.[0]).toMatchObject({ path: '/admin/v1/generated-csr/mine', query: { after: 'cursor' } });
});

it('reads the operator queue across authorities and rejects repeated cursors', async () => {
  const first = { submissionId: 'gcsr:' + 'a'.repeat(64), authorityId: 'ca:1', profileId: 'vpn-client', createdAt: '2026-12-04T00:00:00Z' };
  const second = { ...first, submissionId: 'gcsr:' + 'b'.repeat(64), authorityId: 'ca:2' };
  const mock = vi.fn().mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ submissions: [first, second], next: 'cursor' }) })
    .mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ submissions: [] }) })
    .mockResolvedValueOnce({ status: 200, headers: {}, body: JSON.stringify({ submissions: [], next: 'cursor' }) });
  setTransport(mock);
  await expect(listPendingGeneratedCsrs()).resolves.toEqual({ submissions: [first, second], next: 'cursor' });
  await expect(listPendingGeneratedCsrs('cursor')).resolves.toEqual({ submissions: [] });
  await expect(listPendingGeneratedCsrs('cursor')).rejects.toThrow('cursor did not advance');
  expect(mock.mock.calls[1]?.[0]).toMatchObject({ path: '/admin/v1/generated-csr/pending', query: { after: 'cursor' } });
});
