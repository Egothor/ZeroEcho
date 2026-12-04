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

import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as CsrResult from '@/components/GeneratedCsrResult';

const keyExports = [
  { role: 'primary', encryptedText: '-----BEGIN ENCRYPTED PRIVATE KEY-----\nZHVtbXktcHJpbWFyeQ==\n-----END ENCRYPTED PRIVATE KEY-----' },
  { role: 'alternative', encryptedText: '-----BEGIN ENCRYPTED PRIVATE KEY-----\nZHVtbXktYWx0ZXJuYXRpdmU=\n-----END ENCRYPTED PRIVATE KEY-----' },
] as const;

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('generated CSR result', () => {
  it('displays the exact encrypted text for each role and copies only the selected role', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    render(<CsrResult.GeneratedCsrResult keyExports={keyExports} />);
    const alternative = screen.getByRole('region', { name: 'Encrypted key: alternative' });
    expect(alternative.querySelector('pre')?.textContent).toBe(keyExports[1].encryptedText);
    fireEvent.click(within(alternative).getByRole('button', { name: 'Copy alternative key' }));
    expect(await within(alternative).findByText('Copied.')).toBeVisible();
    expect(writeText).toHaveBeenCalledExactlyOnceWith(keyExports[1].encryptedText);
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('lets the operator select the encrypted text when clipboard access fails', async () => {
    vi.stubGlobal('navigator', { clipboard: { writeText: vi.fn().mockRejectedValue(new Error('denied')) } });
    render(<CsrResult.GeneratedCsrResult keyExports={[keyExports[0]]} />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy primary key' }));
    expect(await screen.findByText(/Select and copy the text manually/)).toBeVisible();
    expect(screen.getByRole('region', { name: 'Encrypted key: primary' }).querySelector('pre')?.textContent).toBe(keyExports[0].encryptedText);
  });

  it('adds the encoded public certificate link when issued and drops key text without the immediate response', () => {
    const { rerender } = render(<CsrResult.GeneratedCsrResult keyExports={keyExports} />);
    const credentialId = 'leaf:abc/def';
    rerender(<CsrResult.GeneratedCsrResult keyExports={keyExports} credentialId={credentialId} publicRepositoryBase="/public/v1" />);
    expect(screen.getByRole('link', { name: 'Open public certificate' })).toHaveAttribute('href', '/public/v1/certificates/leaf%3Aabc%2Fdef');
    expect(screen.getByRole('region', { name: 'Applicant keys' })).toBeVisible();
    rerender(<CsrResult.GeneratedCsrResult credentialId={credentialId} publicRepositoryBase="/public/v1" />);
    expect(screen.queryByRole('region', { name: 'Applicant keys' })).toBeNull();
    expect(screen.getByText('Certificate ID: leaf:abc/def')).toBeVisible();
  });

  it('shows no certificate link without a confirmed public repository', () => {
    render(<CsrResult.GeneratedCsrResult credentialId="leaf:abc" />);
    expect(screen.getByText('Certificate ID: leaf:abc')).toBeVisible();
    expect(screen.queryByRole('link')).toBeNull();
  });
});
