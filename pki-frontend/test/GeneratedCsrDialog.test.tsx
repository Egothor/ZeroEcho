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

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, expect, it } from 'vitest';
import { resetTransport, setTransport } from '@/api/transport';
import * as Dialog from '@/components/GeneratedCsrDialog';
import * as Exports from '@/components/GeneratedCsrExports';
import * as GeneratedPage from '@/pages/GeneratedCsrPage';

afterEach(resetTransport);
const targets = { authorities: [{ authorityId: 'ca:1', displayName: 'Test CA', profiles: [{ profileId: 'leaf', displayName: 'Hybrid leaf' }] }] };
const selection = { policyCommitment: 'v1', sanTypes: [{ type: 'DNS_NAME' }],
  roles: ['primary', 'alternative'].map(role => ({ role, algorithms: [{
    algorithm: `provider:${role}`, signatures: [{ id: `signature:${role}` }],
    parameters: [{ name: 'variant', type: 'select', choices: ['exact-param'], defaultValue: 'exact-param' }],
  }] })),
};

function mount() {
  const query = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={query}><MemoryRouter initialEntries={['/requests']}>
    <Exports.GeneratedCsrExports><Routes>
      <Route path="/requests" element={<Dialog.GeneratedCsrAction />} />
      <Route path="/requests/generated/:requestId" element={<GeneratedPage.GeneratedCsrPage />} />
    </Routes></Exports.GeneratedCsrExports>
  </MemoryRouter></QueryClientProvider>);
  return query;
}

async function select(label: RegExp, option: string) {
  fireEvent.mouseDown(await screen.findByRole('combobox', { name: label }));
  const choices = await screen.findByRole('listbox');
  fireEvent.click(within(choices).getByRole('option', { name: option }));
}

const response = (value: unknown, status = 200) => ({ status, headers: {}, body: JSON.stringify(value) });

it('submits every role and displays immediate exports on the real request route', async () => {
  let payload: Record<string, unknown> | undefined;
  let issued = false;
  setTransport(async ({ method, path, body, query }) => {
    if (path.endsWith('/generated-csr') && method === 'POST') {
      payload = JSON.parse(body ?? '{}') as Record<string, unknown>;
      return response({ requestId: payload.requestId, submissionId: 'csr:scoped', keyExports: [
        { role: 'primary', encryptedText: 'encrypted primary fixture' },
        { role: 'alternative', encryptedText: 'encrypted alternative fixture' },
      ] }, 202);
    }
    if (path.endsWith('/generated-csr')) return response(query ? { ...selection, minimumSans: 1, maximumSans: 1 } : targets);
    if (path === '/admin/v1/realm') return response({ version: 1, requestId: 'wire', operation: 'realm.inspect', status: 'SUCCEEDED',
      failure: null, result: { realmId: 'r', displayName: 'Realm', authorityExposure: 'ALL', authorityCreationPermitted: false,
        publicRepository: { available: true, basePath: '/public/v1' } } });
    if (path.startsWith('/admin/v1/generated-csr/')) return response({
      version: 1, requestId: 'wire', operation: 'request.generate', status: 'SUCCEEDED', failure: null,
      result: { requestId: payload?.requestId, submissionId: 'csr:scoped', authorityId: 'ca:1', profileId: 'leaf',
        state: issued ? 'ISSUED' : 'ACCEPTED', ...(issued ? { credentialId: 'leaf:issued', issuerId: 'issuer:chosen', pathId: 'path:chosen' } : {}) },
    });
    return response({}, 404);
  });
  const client = mount();
  fireEvent.click(await screen.findByRole('button', { name: 'Create CSR' }));
  await select(/Receiving authority/, 'Test CA');
  await select(/Certificate profile/, 'Hybrid leaf');
  expect(await screen.findByRole('button', { name: 'Create and submit' })).toBeDisabled();
  expect(screen.getByRole('textbox', { name: 'Subject distinguished name' })).toHaveAccessibleDescription(/CN=server.example.com/);
  expect(screen.getByText('This profile requires at least one subject alternative name.')).toBeVisible();
  await select(/Algorithm for primary/, 'provider:primary');
  await select(/Algorithm for alternative/, 'provider:alternative');
  expect(screen.getByRole('button', { name: 'Create and submit' })).toBeDisabled();
  fireEvent.click(screen.getByRole('button', { name: 'Add name' }));
  expect(screen.getByRole('button', { name: 'Add name' })).toBeDisabled();
  expect(screen.getByRole('textbox', { name: 'Name 1' })).toHaveAccessibleDescription(/server.example.com/);
  fireEvent.change(screen.getByRole('textbox', { name: 'Name 1' }), { target: { value: 'server.example.com' } });
  fireEvent.change(screen.getByLabelText(/Export passphrase/), { target: { value: 'sample passphrase only' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create and submit' }));
  expect(await screen.findByText('encrypted primary fixture')).toBeVisible();
  expect(screen.getByText('encrypted alternative fixture')).toBeVisible();
  expect(payload).toMatchObject({ authorityId: 'ca:1', profileId: 'leaf', policyCommitment: 'v1', keys: [
    { role: 'primary', algorithm: 'provider:primary', signature: 'signature:primary', parameters: { variant: 'exact-param' } },
    { role: 'alternative', algorithm: 'provider:alternative', signature: 'signature:alternative', parameters: { variant: 'exact-param' } },
  ] });
  expect(JSON.stringify(client.getQueryCache().getAll().map(query => query.state))).not.toContain('encrypted primary fixture');
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  issued = true;
  fireEvent.click(await screen.findByRole('button', { name: 'Refresh status' }));
  expect(await screen.findByRole('link', { name: 'Open public certificate' })).toHaveAttribute('href', '/public/v1/certificates/leaf%3Aissued');
  expect(screen.getByText('encrypted primary fixture')).toBeVisible();
  expect(screen.getByRole('link', { name: 'Open exact issuer path' })).toHaveAttribute('href', '/public/v1/authorities/ca%3A1/issuers/issuer%3Achosen/paths/path%3Achosen');
});

it.each([200, 403])('does not expose the action when the server has no eligible targets (%d)', async status => {
  let complete!: () => void;
  const observed = new Promise<void>(resolve => { complete = resolve; });
  setTransport(async () => { complete(); return response({ authorities: [] }, status); });
  mount();
  await observed;
  expect(screen.queryByRole('button', { name: 'Create CSR' })).toBeNull();
});

it('honors an unavailable server policy without permitting a submission', async () => {
  setTransport(async ({ query }) => response(query ? { ...selection, available: false } : targets));
  mount();
  fireEvent.click(await screen.findByRole('button', { name: 'Create CSR' }));
  await select(/Receiving authority/, 'Test CA');
  await select(/Certificate profile/, 'Hybrid leaf');
  expect(await screen.findByText('The server cannot generate a CSR for this profile.')).toBeVisible();
  expect(screen.queryByRole('button', { name: 'Create and submit' })).toBeNull();
});

it('shows a definite CSR rejection in the dialog without sending the user to request status', async () => {
  setTransport(async ({ method, query }) => method === 'POST'
    ? response({ failure: { code: 'GENERATED_CSR_SUBJECT_INVALID' } }, 400)
    : response(query ? selection : targets));
  mount();
  fireEvent.click(await screen.findByRole('button', { name: 'Create CSR' }));
  await select(/Receiving authority/, 'Test CA');
  await select(/Certificate profile/, 'Hybrid leaf');
  await select(/Algorithm for primary/, 'provider:primary');
  await select(/Algorithm for alternative/, 'provider:alternative');
  fireEvent.change(screen.getByLabelText(/Export passphrase/), { target: { value: 'sample passphrase only' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create and submit' }));
  expect(await screen.findByText(/Enter the subject as an X.500 distinguished name/)).toBeVisible();
  expect(screen.queryByRole('button', { name: 'Check request status' })).toBeNull();
});

it('loads profiles through an empty filtered authority and profile page', async () => {
  setTransport(async ({ query }) => {
    if (query?.afterAuthorityId === 'filtered-authority') return response({
      authorities: [{ authorityId: 'ca:1', displayName: 'Test CA', profiles: [], nextProfileId: 'filtered-profile' }],
    });
    if (query?.afterProfileId === 'filtered-profile') return response(targets);
    if (query?.profileId) return response(selection);
    return response({ authorities: [], nextAuthorityId: 'filtered-authority' });
  });
  mount();
  fireEvent.click(await screen.findByRole('button', { name: 'Create CSR' }));
  fireEvent.click(screen.getByRole('button', { name: 'Load more authorities' }));
  const authority = screen.getByRole('combobox', { name: /Receiving authority/ });
  fireEvent.mouseDown(authority);
  fireEvent.click(await screen.findByRole('option', { name: 'Test CA' }));
  fireEvent.click(screen.getByRole('button', { name: 'Load more profiles' }));
  await select(/Certificate profile/, 'Hybrid leaf');
  expect(await screen.findByRole('combobox', { name: /Algorithm for alternative/ })).toBeVisible();
  expect(authority).toHaveTextContent('Test CA');
});
