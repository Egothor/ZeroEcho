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

import { render, screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import * as Profiles from '@/components/operation/CertificateProfileDetails';
import { encodeProfileDocument } from '@/api/certificateProfileDocument';
import { newCertificateProfile } from '@/api/certificateProfileSchema';

it('shows compact profile settings, ordered rules and metadata without editable controls', () => {
  const draft = newCertificateProfile();
  const document = encodeProfileDocument({
    ...draft, profileId: 'server-tls', profileVersion: 5, displayName: 'TLS služba',
    subject: { allowEmpty: false, rules: [
      { oid: '2.5.4.3', source: 'REQUESTER', maximumOccurrences: 1 },
      { oid: '2.5.4.10', source: 'PROFILE_FIXED', fixedValue: 'Acme', maximumOccurrences: 1 },
    ] },
  });
  const result = { document, profileId: 'server-tls', profileVersion: 5, canonicalSha256: 'canonical-fingerprint' };
  render(<Profiles.CertificateProfileDetails result={result} />);
  expect(screen.getByRole('heading', { name: 'TLS služba' })).toBeVisible();
  expect(screen.getByText('Version 5 · server-tls')).toBeVisible();
  const subject = within(screen.getByRole('region', { name: 'Subject' }));
  expect(subject.getByText('No')).toBeVisible();
  const rules = subject.getAllByRole('listitem');
  expect(rules).toHaveLength(2);
  expect(within(rules[0]!).getByText('2.5.4.3')).toBeVisible();
  expect(within(rules[1]!).getByText('Acme')).toBeVisible();
  expect(screen.getByText('canonical-fingerprint')).toBeVisible();
  expect(screen.queryByText(document)).not.toBeInTheDocument();
  expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
  expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
});

it.each([
  { result: { profileId: 'legacy' }, message: 'This server did not include the certificate profile document.' },
  { result: { profileId: 'legacy', document: '!!invalid-base64!!' }, message: 'The certificate profile document could not be read.' },
])('shows safe metadata when the stored document is unavailable', ({ result, message }) => {
  render(<Profiles.CertificateProfileDetails result={result} />);
  expect(screen.getByRole('alert')).toHaveTextContent(message);
  expect(screen.getByText('legacy')).toBeVisible();
  expect(screen.queryByText('!!invalid-base64!!')).not.toBeInTheDocument();
});
