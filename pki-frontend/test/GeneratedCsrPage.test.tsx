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
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, expect, it } from 'vitest';
import { resetTransport, setTransport } from '@/api/transport';
import * as GeneratedPage from '@/pages/GeneratedCsrPage';

afterEach(resetTransport);

it('distinguishes an absent accepted CSR from an unavailable status read', async () => {
  setTransport(async () => ({ status: 404, headers: {}, body: '{}' }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/requests/generated/request-1']}>
    <Routes><Route path="/requests/generated/:requestId" element={<GeneratedPage.GeneratedCsrPage />} /></Routes>
  </MemoryRouter></QueryClientProvider>);
  expect(await screen.findByText('No accepted CSR is available for this request ID.')).toBeVisible();
  expect(screen.queryByRole('region', { name: 'Applicant keys' })).toBeNull();
});

it('reopens an issued request by ID with no key export and a public certificate link', async () => {
  setTransport(async ({ path }) => ({
    status: 200, headers: {},
    body: JSON.stringify(path === '/admin/v1/realm'
      ? { version: 1, requestId: 'wire', operation: 'realm.inspect', status: 'SUCCEEDED', failure: null,
        result: { realmId: 'r', displayName: 'Realm', authorityExposure: 'ALL', authorityCreationPermitted: false,
          publicRepository: { available: true, basePath: '/public/v1' } } }
      : { result: { requestId: 'request-1', submissionId: 'csr:scoped', authorityId: 'ca:1', profileId: 'leaf',
        state: 'ISSUED', credentialId: 'leaf:1' } }),
  }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/requests/generated/request-1']}>
    <Routes><Route path="/requests/generated/:requestId" element={<GeneratedPage.GeneratedCsrPage />} /></Routes>
  </MemoryRouter></QueryClientProvider>);
  expect(await screen.findByText('CSR submission ID: csr:scoped')).toBeVisible();
  expect(await screen.findByRole('link', { name: 'Open public certificate' })).toHaveAttribute('href', '/public/v1/certificates/leaf%3A1');
  expect(screen.queryByRole('region', { name: 'Applicant keys' })).toBeNull();
});

it.each(['BLOCKED', 'ISSUANCE_STARTED'] as const)('reports key loss only after confirmation and describes %s accurately', async outcome => {
  let posts = 0;
  setTransport(async ({ method, path, body }) => ({
    status: 200, headers: {},
    body: JSON.stringify(method === 'POST'
      ? (() => {
        posts += 1;
        expect(path).toBe('/admin/v1/generated-csr/request-1/key-loss');
        expect(body).toBe('{"version":1}');
        return { result: { outcome } };
      })()
      : path === '/admin/v1/realm'
        ? { version: 1, requestId: 'wire', operation: 'realm.inspect', status: 'SUCCEEDED', failure: null,
          result: { realmId: 'r', displayName: 'Realm', authorityExposure: 'ALL', authorityCreationPermitted: false } }
        : { result: { requestId: 'request-1', submissionId: 'csr:scoped', authorityId: 'ca:1', profileId: 'leaf',
          state: posts && outcome === 'BLOCKED' ? 'BLOCKED' : 'ACCEPTED' } }),
  }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/requests/generated/request-1']}>
    <Routes><Route path="/requests/generated/:requestId" element={<GeneratedPage.GeneratedCsrPage />} /></Routes>
  </MemoryRouter></QueryClientProvider>);
  fireEvent.click(await screen.findByRole('button', { name: 'Report key loss' }));
  expect(posts).toBe(0);
  fireEvent.click(screen.getByRole('button', { name: 'Confirm key loss' }));
  expect(await screen.findByText(outcome === 'BLOCKED' ? /Issuance is blocked/ : /Contact the PKI operator/)).toBeVisible();
  expect(posts).toBe(1);
  if (outcome === 'ISSUANCE_STARTED') expect(screen.queryByText(/Issuance is blocked/)).toBeNull();
});
