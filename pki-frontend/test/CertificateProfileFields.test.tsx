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

import { useState } from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import * as ProfileEditor from '@/components/operation/CertificateProfileFields';
import { newCertificateProfile, type ProfileObject } from '@/api/certificateProfileSchema';

function setup(value = newCertificateProfile(), editing = false, disabled = false) {
  const change = vi.fn<(draft: ProfileObject) => void>();
  function Editor() {
    const [draft, setDraft] = useState(value);
    return <ProfileEditor.CertificateProfileFields value={draft} editing={editing} disabled={disabled}
      onChange={next => { change(next); setDraft(next); }} />;
  }
  render(<Editor />);
  return change;
}

it('edits text, numeric policy, and boolean policy values in a new draft', () => {
  const change = setup();
  const id = screen.getByRole('textbox', { name: 'Profile ID' });
  expect(id).not.toHaveAttribute('readonly');
  fireEvent.change(id, { target: { value: 'server-tls' } });
  fireEvent.change(screen.getByRole('spinbutton', { name: 'Maximum total SANs' }), { target: { value: '4' } });
  fireEvent.click(screen.getByRole('checkbox', { name: 'Require a service identity' }));
  expect(change).toHaveBeenLastCalledWith(expect.objectContaining({
    profileId: 'server-tls',
    subjectAlternativeNames: expect.objectContaining({ maximumTotal: 4, serviceIdentityRequired: false }),
  }));
});

it('applies the selected certificate class and its applicable policy sections', () => {
  const change = setup();
  fireEvent.mouseDown(screen.getByRole('combobox', { name: 'Certificate type' }));
  fireEvent.click(screen.getByRole('option', { name: 'ROOT_CA' }));
  expect(screen.getByRole('group', { name: 'CA certificate' })).toBeVisible();
  expect(screen.queryByRole('group', { name: 'Subject alternative names' })).not.toBeInTheDocument();
  const draft = change.mock.lastCall?.[0];
  expect(draft?.certificateType).toBe('ROOT_CA');
  expect(draft).not.toHaveProperty('subjectAlternativeNames');
});

it('preserves profile identity and assigned version while adding and removing list items', () => {
  const change = setup({ ...newCertificateProfile(), profileId: 'server-tls', profileVersion: 9 }, true);
  expect(screen.getByRole('textbox', { name: 'Profile ID' })).toHaveAttribute('readonly');
  const version = screen.getByRole('spinbutton', { name: 'Version' });
  expect(version).toHaveAttribute('readonly');
  expect(version).toHaveValue(9);
  const rules = within(screen.getByRole('group', { name: 'Subject rules' }));
  fireEvent.click(rules.getByRole('button', { name: 'Add subject rule' }));
  expect(rules.getAllByRole('textbox', { name: 'Subject attribute OID' })).toHaveLength(2);
  fireEvent.click(rules.getByRole('button', { name: 'Remove subject rule 2' }));
  expect(rules.getAllByRole('textbox', { name: 'Subject attribute OID' })).toHaveLength(1);
  expect(change).toHaveBeenLastCalledWith(expect.objectContaining({ profileId: 'server-tls', profileVersion: 9 }));
});

it('disables editing and list actions during a submission', () => {
  const change = setup(newCertificateProfile(), false, true);
  expect(screen.getByRole('textbox', { name: 'Display name' })).toBeDisabled();
  const add = screen.getByRole('button', { name: 'Add subject rule' });
  expect(add).toBeDisabled();
  fireEvent.click(add);
  expect(change).not.toHaveBeenCalled();
});
