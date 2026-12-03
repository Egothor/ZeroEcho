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

/** One JSON value in the certificate profile editor. */
export type ProfileValue = string | number | boolean | ProfileObject | ProfileValue[];

/** A JSON object in a schema-version 5 certificate profile draft. */
export interface ProfileObject {
  readonly [key: string]: ProfileValue;
}

/** Describes a labelled control and any nested or repeated controls for its value. */
export interface ProfileField {
  readonly key: string;
  readonly label: string;
  readonly kind: 'text' | 'number' | 'boolean' | 'select' | 'object' | 'list';
  readonly choices?: readonly string[];
  readonly fields?: ProfileFields;
  readonly item?: ProfileField;
  readonly optional?: boolean;
  readonly defaultValue?: ProfileValue;
  readonly readOnly?: boolean;
}

type ProfileFields = (value: ProfileObject) => readonly ProfileField[];

const KEY_FAMILIES = ['RSA', 'ECDSA', 'Ed25519', 'Ed448', 'SPHINCS+', 'ML-DSA', 'SLH-DSA', 'LMS', 'XMSS'];
const LEAF_KEY_USAGES = ['DIGITAL_SIGNATURE', 'CONTENT_COMMITMENT', 'KEY_ENCIPHERMENT', 'DATA_ENCIPHERMENT',
  'KEY_AGREEMENT', 'ENCIPHER_ONLY', 'DECIPHER_ONLY'];
const DISCLOSURE_POLICIES = ['OWNER_ONLY', 'PUBLIC', 'PUBLIC_UNLISTED', 'AUTHENTICATED', 'RESTRICTED', 'NOT_PUBLISHED'];

function line(key: string, label: string, defaultValue = ''): ProfileField {
  return { key, label, kind: 'text', defaultValue };
}

function number(key: string, label: string, defaultValue: number): ProfileField {
  return { key, label, kind: 'number', defaultValue };
}

function flag(key: string, label: string, defaultValue = false): ProfileField {
  return { key, label, kind: 'boolean', defaultValue };
}

function choice(key: string, label: string, choices: readonly string[], defaultValue = choices[0]): ProfileField {
  return { key, label, kind: 'select', choices, defaultValue };
}

function section(key: string, label: string, fields: ProfileFields, optional = false): ProfileField {
  return { key, label, kind: 'object', fields, optional };
}

function list(key: string, label: string, item: ProfileField, defaultValue: ProfileValue[] = []): ProfileField {
  return { key, label, kind: 'list', item, defaultValue };
}

function bindingFields(): readonly ProfileField[] {
  return [
    line('bindingId', 'Binding ID'),
    line('semanticCommitment', 'Binding commitment'),
  ];
}

function algorithmFields(value: ProfileObject): readonly ProfileField[] {
  return [
    choice('mode', 'Binding mode', ['STANDARD_ONLY', 'EXPLICIT']),
    ...(value.mode === 'EXPLICIT' ? [
      section('subjectPublicKey', 'Subject public key binding', bindingFields, true),
      section('csrSignature', 'CSR signature binding', bindingFields, true),
      section('certificateSignature', 'Certificate signature binding', bindingFields, true),
      section('crlSignature', 'CRL signature binding', bindingFields, true),
    ] : []),
  ];
}

function subjectRuleFields(value: ProfileObject): readonly ProfileField[] {
  return [
    line('oid', 'Subject attribute OID', '2.5.4.3'),
    choice('source', 'Value source', ['REQUESTER', 'PROFILE_FIXED']),
    number('minimumOccurrences', 'Minimum occurrences', 1),
    number('maximumOccurrences', 'Maximum occurrences', 1),
    number('maximumUtf8Bytes', 'Maximum UTF-8 bytes', 253),
    ...(value.source === 'PROFILE_FIXED' ? [line('fixedValue', 'Fixed value')] : []),
  ];
}

const subjectRule = section('', 'Subject rule', subjectRuleFields);

function subjectFields(): readonly ProfileField[] {
  return [
    flag('allowEmpty', 'Allow an empty subject'),
    list('rules', 'Subject rules', subjectRule, [initialProfileFieldValue(subjectRule)]),
  ];
}

function sanRuleFields(value: ProfileObject): readonly ProfileField[] {
  return [
    choice('type', 'SAN type', ['DNS_NAME', 'IP_ADDRESS', 'URI', 'RFC822_NAME']),
    number('minimumOccurrences', 'Minimum occurrences', 0),
    number('maximumOccurrences', 'Maximum occurrences', 64),
    ...((value.type ?? 'DNS_NAME') === 'DNS_NAME' ? [flag('wildcardAllowed', 'Allow wildcard DNS names')] : []),
    ...(value.type === 'IP_ADDRESS' ? [flag('ipv4Allowed', 'Allow IPv4', true), flag('ipv6Allowed', 'Allow IPv6', true)] : []),
    ...(value.type === 'URI' ? [list('allowedSchemes', 'Allowed URI schemes', line('', 'URI scheme'), ['https'])] : []),
  ];
}

const sanRule = section('', 'SAN rule', sanRuleFields);

function sanFields(): readonly ProfileField[] {
  return [
    number('minimumTotal', 'Minimum total SANs', 1),
    number('maximumTotal', 'Maximum total SANs', 64),
    flag('serviceIdentityRequired', 'Require a service identity', true),
    flag('emailIdentityRequired', 'Require an email identity'),
    flag('criticalWhenSubjectNonEmpty', 'Mark SAN critical when the subject is present'),
    list('rules', 'SAN rules', sanRule, [initialProfileFieldValue(sanRule)]),
  ];
}

function leafFields(): readonly ProfileField[] {
  return [
    flag('basicConstraintsCritical', 'Mark basic constraints critical', true),
    flag('keyUsageCritical', 'Mark key usage critical', true),
    list('keyUsage', 'Key usages', choice('', 'Key usage', LEAF_KEY_USAGES), ['DIGITAL_SIGNATURE']),
    flag('extendedKeyUsageCritical', 'Mark extended key usage critical'),
    list('extendedKeyUsage', 'Extended key usages', line('', 'Extended key usage OID'), ['1.3.6.1.5.5.7.3.1']),
    list('allowedKeyAlgorithms', 'Allowed key families', choice('', 'Key family', KEY_FAMILIES), ['ECDSA', 'Ed25519', 'RSA']),
  ];
}

function caFields(root: boolean): readonly ProfileField[] {
  return [
    flag('basicConstraintsCritical', 'Mark basic constraints critical', true),
    number('pathLengthConstraint', 'Path length constraint (−1 for unlimited)', root ? 1 : 0),
    flag('keyUsageCritical', 'Mark key usage critical', true),
    list('keyUsages', 'Key usages', choice('', 'Key usage', ['KEY_CERT_SIGN', 'CRL_SIGN']), ['KEY_CERT_SIGN', 'CRL_SIGN']),
    list('allowedSubjectKeyAlgorithms', 'Allowed subject key families', choice('', 'Key family', KEY_FAMILIES), ['ECDSA', 'Ed25519', 'RSA']),
  ];
}

function confirmationFields(): readonly ProfileField[] {
  return [
    choice('disclosurePolicy', 'Disclosure policy', DISCLOSURE_POLICIES),
    line('confirmationWindow', 'Confirmation window (ISO 8601)', 'PT24H'),
    line('proofSuiteId', 'Proof suite ID', 'zeroecho.signature-pop.v1'),
    line('proofSuiteCommitment', 'Proof suite commitment', '5ab6ec453561975d8978076cb31227cd68bc1f66da417bfb500002704be5ef11'),
  ];
}

function hybridFields(leaf: boolean): ProfileFields {
  return value => {
    // Schema-v5 documents can omit the source for managed alternative keys.
    const defaultSource = value.altKeyRef !== undefined || !leaf ? 'MANAGED' : 'REQUEST';
    const source = value.subjectKeySource ?? defaultSource;
    return [
      choice('type', 'Hybrid mode', ['TWIN_CERTIFICATE', 'ALT_SIGNATURE']),
      ...(value.type === 'ALT_SIGNATURE' ? [
        line('altSignatureAlgorithmId', 'Alternative signature algorithm ID'),
        choice('subjectKeySource', 'Alternative subject key source', ['MANAGED', 'REQUEST'], defaultSource),
        ...(source === 'MANAGED' ? [line('altKeyRef', 'Managed alternative key reference')] : []),
      ] : []),
    ];
  };
}

/**
 * Returns the profile controls for the selected certificate class.
 * The document schema number is fixed and is carried in the draft.
 * @param value - Current profile draft whose certificate type selects the applicable fields.
 * @returns A list of profile controls in display order.
 */
export function profileFields(value: ProfileObject): readonly ProfileField[] {
  const leaf = value.certificateType === 'END_ENTITY';
  return [
    line('profileId', 'Profile ID'),
    { ...number('profileVersion', 'Version', 1), readOnly: true },
    line('displayName', 'Display name'),
    choice('certificateType', 'Certificate type', ['END_ENTITY', 'ROOT_CA', 'INTERMEDIATE_CA', 'CROSS_CA']),
    line('formatId', 'Format ID', 'x509'),
    line('maxValidity', 'Maximum validity (ISO 8601)', 'PT8760H'),
    choice('approvalRequirement', 'Issuance approval', ['NONE', 'SINGLE', 'THRESHOLD']),
    section('algorithmBindings', 'Algorithm bindings', algorithmFields),
    section('subject', 'Subject', subjectFields),
    ...(leaf ? [
      section('subjectAlternativeNames', 'Subject alternative names', sanFields),
      section('leafCertificate', 'End-entity certificate', leafFields),
      section('confirmationPolicy', 'Confirmation policy', confirmationFields),
    ] : [section('caCertificate', 'CA certificate', () => caFields(value.certificateType === 'ROOT_CA'))]),
    section('hybridMode', 'Hybrid policy', hybridFields(leaf), true),
  ];
}

/**
 * Creates an independent default value for a newly added control.
 * @param field - Control whose default value should be instantiated.
 * @returns A JSON value independent of the schema defaults.
 */
export function initialProfileFieldValue(field: ProfileField): ProfileValue {
  if (field.kind === 'object' && field.fields) {
    return addRequiredValues({}, field.fields);
  }
  return structuredClone(field.defaultValue ?? '');
}

function addRequiredValues(value: ProfileObject, fields: ProfileFields): ProfileObject {
  const result = { ...value };
  for (const field of fields(result)) {
    if (!field.optional && result[field.key] === undefined) {
      result[field.key] = initialProfileFieldValue(field);
    }
  }
  return result;
}

/**
 * Creates a new version-one TLS profile draft with editable identity and policy defaults.
 * @returns A fresh schema-version 5 draft with an empty profile ID and display name.
 */
export function newCertificateProfile(): ProfileObject {
  return addRequiredValues({ schemaVersion: 5, certificateType: 'END_ENTITY' }, profileFields);
}

/**
 * Applies an edit to a cloned profile object. With a field provider, removes
 * controls that ceased to apply and initializes newly required controls.
 * @param value - Profile or nested form object before the edit.
 * @param field - Control identifying the key to change.
 * @param next - Replacement value or undefined to remove an optional field.
 * @param fields - Provider of the currently applicable controls for this object.
 * @returns The updated object with original input values left intact.
 */
export function changeProfileField(
  value: ProfileObject,
  field: ProfileField,
  next: ProfileValue | undefined,
  fields?: ProfileFields,
): ProfileObject {
  const result = { ...value };
  if (next === undefined) delete result[field.key];
  else result[field.key] = next;
  if (!fields) return result;
  const applicable = new Set(fields(result).map(active => active.key));
  for (const previous of fields(value)) {
    if (!applicable.has(previous.key)) delete result[previous.key];
  }
  return addRequiredValues(result, fields);
}
