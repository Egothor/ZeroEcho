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

import { describe, expect, it } from 'vitest';
import {
  changeProfileField, initialProfileFieldValue, newCertificateProfile, profileFields,
  type ProfileField, type ProfileObject,
} from '@/api/certificateProfileSchema';

function field(fields: readonly ProfileField[], key: string): ProfileField {
  const match = fields.find(candidate => candidate.key === key);
  if (!match) throw new Error(`Missing profile control: ${key}`);
  return match;
}

describe('certificate profile field schema', () => {
  it('creates independent version-one TLS defaults and keeps derived fields out of controls', () => {
    const draft = newCertificateProfile();
    expect(draft).toMatchObject({
      schemaVersion: 5, profileVersion: 1, profileId: '', displayName: '', certificateType: 'END_ENTITY',
      subjectAlternativeNames: { rules: [{ type: 'DNS_NAME', wildcardAllowed: false }] },
      confirmationPolicy: { proofSuiteId: 'zeroecho.signature-pop.v1', disclosurePolicy: 'OWNER_ONLY' },
    });
    expect(draft.confirmationPolicy).not.toHaveProperty('policyCommitment');
    expect(profileFields(draft).map(control => control.key)).not.toContain('schemaVersion');
    expect(field(profileFields(draft), 'profileVersion').readOnly).toBe(true);
    expect(newCertificateProfile().leafCertificate).not.toBe(draft.leafCertificate);
  });

  it('switches certificate class without carrying incompatible sections into the draft', () => {
    const draft: ProfileObject = { ...newCertificateProfile(), profileId: 'server-tls', profileVersion: 9 };
    const changeType = field(profileFields(draft), 'certificateType');
    const root = changeProfileField(draft, changeType, 'ROOT_CA', profileFields);
    expect(root).toMatchObject({ profileId: 'server-tls', profileVersion: 9, caCertificate: { pathLengthConstraint: 1 } });
    for (const key of ['leafCertificate', 'subjectAlternativeNames', 'confirmationPolicy']) {
      expect(root).not.toHaveProperty(key);
    }
    const leaf = changeProfileField(root, changeType, 'END_ENTITY', profileFields);
    expect(leaf.leafCertificate).toEqual(draft.leafCertificate);
    expect(leaf).not.toHaveProperty('caCertificate');
    expect(draft).not.toHaveProperty('caCertificate');
  });

  it('initializes SAN variants and discards fields specific to the previous SAN type', () => {
    const fields = field(profileFields(newCertificateProfile()), 'subjectAlternativeNames').fields!;
    const item = field(fields({}), 'rules').item!;
    const ruleFields = item.fields!;
    const rule = initialProfileFieldValue(item) as ProfileObject;
    const type = field(ruleFields(rule), 'type');
    const ip = changeProfileField(rule, type, 'IP_ADDRESS', ruleFields);
    expect(ip).toMatchObject({ type: 'IP_ADDRESS', ipv4Allowed: true, ipv6Allowed: true });
    expect(ip).not.toHaveProperty('wildcardAllowed');
    const uri = changeProfileField(ip, type, 'URI', ruleFields);
    expect(uri).toMatchObject({ allowedSchemes: ['https'] });
    expect(uri).not.toHaveProperty('ipv4Allowed');
    expect(changeProfileField(uri, type, 'RFC822_NAME', ruleFields)).toEqual({
      type: 'RFC822_NAME', minimumOccurrences: 0, maximumOccurrences: 64,
    });
  });

  it('adds and removes fixed subject values as the source changes', () => {
    const fields = field(profileFields(newCertificateProfile()), 'subject').fields!;
    const item = field(fields({}), 'rules').item!;
    const ruleFields = item.fields!;
    const requester = initialProfileFieldValue(item) as ProfileObject;
    const source = field(ruleFields(requester), 'source');
    const fixed = changeProfileField(requester, source, 'PROFILE_FIXED', ruleFields);
    expect(fixed).toHaveProperty('fixedValue', '');
    expect(changeProfileField(fixed, source, 'REQUESTER', ruleFields)).toEqual(requester);
  });

  it('preserves canonical managed hybrid profiles and drops managed keys when switching sources', () => {
    const hybridFields = field(profileFields(newCertificateProfile()), 'hybridMode').fields!;
    const canonical = { type: 'ALT_SIGNATURE', altSignatureAlgorithmId: 'example', altKeyRef: 'managed-key' };
    const source = field(hybridFields(canonical), 'subjectKeySource');
    expect(source.defaultValue).toBe('MANAGED');
    expect(changeProfileField(canonical, source, 'REQUEST', hybridFields)).toEqual({
      type: 'ALT_SIGNATURE', altSignatureAlgorithmId: 'example', subjectKeySource: 'REQUEST',
    });
  });
});
