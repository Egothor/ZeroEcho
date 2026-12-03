/*******************************************************************************
 * Copyright (C) 2026, Leo Galambos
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

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { decodeProfileDocument, encodeProfileDocument, loadProfileRevision, prepareProfileDocument } from '@/api/certificateProfileDocument';
import { executeOperation, type ExecuteOutcome } from '@/api/operations';

vi.mock('@/api/operations', () => ({ executeOperation: vi.fn() }));

const execute = vi.mocked(executeOperation);
const document = {
  schemaVersion: 5,
  profileId: 'server-tls',
  profileVersion: 2,
  displayName: 'Síťový certifikát 🔒',
  confirmationPolicy: { proofSuiteId: 'proof', policyCommitment: 'server-derived' },
};

function succeeded(operation: string, result: Record<string, unknown>): ExecuteOutcome {
  return { kind: 'succeeded', envelope: { version: 1, requestId: 'request', operation, status: 'SUCCEEDED', result, failure: null } };
}

describe('certificate profile document transport', () => {
  it('round-trips Unicode labels through UTF-8 bytes', () => {
    const encoded = encodeProfileDocument(document);
    const raw = Uint8Array.from(atob(encoded), character => character.charCodeAt(0));
    expect(new TextDecoder().decode(raw)).toContain(document.displayName);
    expect(decodeProfileDocument(encoded)).toEqual(document);
  });

  it('rejects malformed, non-object, and unsupported documents', () => {
    expect(() => decodeProfileDocument('!')).toThrow();
    expect(() => decodeProfileDocument(btoa('{bad json'))).toThrow(SyntaxError);
    expect(() => decodeProfileDocument(btoa('[]'))).toThrow('Unsupported certificate profile document.');
    expect(() => decodeProfileDocument(encodeProfileDocument({ schemaVersion: 4 }))).toThrow('Unsupported certificate profile document.');
    expect(() => decodeProfileDocument(btoa(String.fromCharCode(0xff)))).toThrow(TypeError);
  });

  it('omits only the derived field from the editable confirmation policy', () => {
    const encoded = encodeProfileDocument(document);
    const prepared = decodeProfileDocument(prepareProfileDocument(encoded));
    expect(prepared).toEqual({ ...document, confirmationPolicy: { proofSuiteId: 'proof' } });
    expect(decodeProfileDocument(encoded)).toEqual(document);
  });

  it('retains a profile without a confirmation policy', () => {
    const ca = { schemaVersion: 5, profileId: 'root-ca', profileVersion: 1 };
    expect(decodeProfileDocument(prepareProfileDocument(encodeProfileDocument(ca)))).toEqual(ca);
  });
});

describe('certificate profile revision loading', () => {
  beforeEach(() => execute.mockReset());

  function mockVersions(versions = [3, 2, 4], activeVersion: number | undefined = 3) {
    execute.mockResolvedValueOnce(succeeded('profile.list', { versions: versions.map(profileVersion => ({ profileVersion })), activeVersion }));
  }

  it('uses the exact selected source and assigns the next highest version in the selected authority', async () => {
    mockVersions();
    execute.mockResolvedValueOnce(succeeded('profile.inspect', { document: encodeProfileDocument(document) }));
    const signal = new AbortController().signal;
    await expect(loadProfileRevision('server-tls', 'ca:selected', 2, signal)).resolves.toEqual({ ...document, profileVersion: 5 });
    expect(execute).toHaveBeenNthCalledWith(1, expect.objectContaining({ id: 'profile.list' }),
      { profileId: 'server-tls', __authorityId: 'ca:selected' }, { signal });
    expect(execute).toHaveBeenNthCalledWith(2, expect.objectContaining({ id: 'profile.inspect' }),
      { profileId: 'server-tls', profileVersion: 2, __authorityId: 'ca:selected' }, { signal });
  });

  it('uses the active version when no source is supplied', async () => {
    mockVersions();
    execute.mockResolvedValueOnce(succeeded('profile.inspect', { document: encodeProfileDocument({ ...document, profileVersion: 3 }) }));
    const signal = new AbortController().signal;
    await expect(loadProfileRevision('server-tls', 'ca:selected', undefined, signal)).resolves.toMatchObject({ profileVersion: 5 });
    expect(execute).toHaveBeenLastCalledWith(expect.objectContaining({ id: 'profile.inspect' }),
      expect.objectContaining({ profileVersion: 3 }), { signal });
  });

  it('rejects unavailable versions and rejects overflow before inspection', async () => {
    const signal = new AbortController().signal;
    mockVersions();
    await expect(loadProfileRevision('server-tls', 'ca:selected', 1, signal)).rejects.toThrow('The selected profile version is unavailable.');
    mockVersions([2, Number.MAX_SAFE_INTEGER], 2);
    await expect(loadProfileRevision('server-tls', 'ca:selected', 2, signal)).rejects.toThrow('The selected profile version is unavailable.');
    expect(execute).toHaveBeenCalledTimes(2);
  });

  it('rejects missing document and mismatched identity rather than producing a replacement draft', async () => {
    const signal = new AbortController().signal;
    mockVersions();
    execute.mockResolvedValueOnce(succeeded('profile.inspect', {}));
    await expect(loadProfileRevision('server-tls', 'ca:selected', 2, signal)).rejects.toThrow('did not return an editable certificate profile');
    mockVersions();
    execute.mockResolvedValueOnce(succeeded('profile.inspect', { document: encodeProfileDocument({ ...document, profileId: 'different' }) }));
    await expect(loadProfileRevision('server-tls', 'ca:selected', 2, signal)).rejects.toThrow('identity does not match');
  });
});
