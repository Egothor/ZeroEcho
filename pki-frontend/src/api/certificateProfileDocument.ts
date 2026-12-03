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

import { operationSpec } from '@/api/operationCatalog';
import { executeOperation, type FieldValue } from '@/api/operations';
import type { ProfileObject } from '@/api/certificateProfileSchema';

function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

/**
 * Encodes an edited document as UTF-8 for the profile operation transport.
 * @param document - Schema-v5 draft.
 * @returns Transport Base64.
 */
export function encodeProfileDocument(document: ProfileObject): string {
  const bytes = new TextEncoder().encode(JSON.stringify(document));
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Decodes a schema-v5 profile returned by the profile inspect operation.
 * @param encoded - Base64-encoded UTF-8 document.
 * @returns Decoded profile object.
 * @throws If the bytes or document schema cannot be read.
 */
export function decodeProfileDocument(encoded: string): ProfileObject {
  const bytes = Uint8Array.from(atob(encoded), character => character.charCodeAt(0));
  const document = record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)));
  if (document?.schemaVersion !== 5) throw new Error('Unsupported certificate profile document.');
  return document as ProfileObject;
}

/**
 * Prepares the authoring request without the commitment derived by the server.
 * @param encoded - Base64-encoded profile draft.
 * @returns Transport Base64 for the authoring operation.
 */
export function prepareProfileDocument(encoded: string): string {
  const document = decodeProfileDocument(encoded);
  const policy = record(document.confirmationPolicy);
  if (policy) delete policy.policyCommitment;
  return encodeProfileDocument(document);
}

async function readProfile(operationId: string, values: Record<string, FieldValue>, signal: AbortSignal) {
  const spec = operationSpec(operationId);
  if (!spec) throw new Error('This server does not support profile editing.');
  const outcome = await executeOperation(spec, values, { signal });
  if (outcome.kind !== 'succeeded') {
    throw new Error(outcome.envelope.failure?.messageKey ?? 'Could not load the certificate profile.');
  }
  return record(outcome.envelope.result);
}

function version(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

/**
 * Loads a source document and assigns a number above every stored version.
 * @param profileId - Stable profile identifier.
 * @param authorityId - Authorization scope used for the read operations.
 * @param selectedVersion - Source version, defaulting to active or latest when absent.
 * @param signal - Aborts the read when the editor closes or its scope changes.
 * @returns Editable draft for the next version.
 * @throws If the source cannot be read or verified against the selection.
 */
export async function loadProfileRevision(profileId: string, authorityId: string, selectedVersion: FieldValue, signal: AbortSignal): Promise<ProfileObject> {
  const selection = { profileId, __authorityId: authorityId };
  const list = await readProfile('profile.list', selection, signal);
  const versions: unknown[] = Array.isArray(list?.versions) ? list.versions : [];
  const numbers = versions.map(item => record(item)?.profileVersion);
  if (!numbers.length || !numbers.every(version)) throw new Error('The server returned an invalid profile version list.');
  const latest = numbers.reduce((maximum, value) => Math.max(maximum, value), 0);
  const source = selectedVersion ?? list?.activeVersion ?? latest;
  if (!version(source) || !numbers.includes(source) || !version(latest + 1)) {
    throw new Error('The selected profile version is unavailable.');
  }
  const inspected = await readProfile('profile.inspect', { ...selection, profileVersion: source }, signal);
  if (typeof inspected?.document !== 'string') throw new Error('The server did not return an editable certificate profile document.');
  const document = decodeProfileDocument(inspected.document);
  if (document.profileId !== profileId || document.profileVersion !== source) {
    throw new Error('The returned certificate profile identity does not match the selected version.');
  }
  return { ...document, profileVersion: latest + 1 };
}
