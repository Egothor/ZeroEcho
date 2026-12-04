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

import { z } from 'zod';
import { request } from '@/api/client';

const PATH = '/admin/v1/generated-csr';
const name = z.string().min(1);
const parameter = z.object({
  name,
  label: name.optional(),
  type: z.enum(['integer', 'select', 'boolean', 'text']),
  required: z.boolean().optional(),
  minimum: z.number().int().safe().optional(),
  maximum: z.number().int().safe().optional(),
  step: z.number().int().safe().positive().optional(),
  choices: z.array(name).optional(),
  defaultValue: z.union([z.string(), z.boolean(), z.number().int().safe()]).optional(),
});
const signature = z.object({ id: name, displayName: name.optional() });
const algorithm = z.object({ algorithm: name, displayName: name.optional(), signatures: z.array(signature).min(1), parameters: z.array(parameter) });
const role = z.object({ role: name, algorithms: z.array(algorithm).min(1) });
const profile = z.object({ profileId: name, displayName: name.optional() });
const authority = z.object({ authorityId: name, displayName: name.optional(), profiles: z.array(profile), nextProfileId: name.optional() });
const catalog = z.object({ authorities: z.array(authority), nextAuthorityId: name.optional() });
const selection = z.object({
  policyCommitment: name,
  roles: z.array(role).min(1),
  sanTypes: z.array(z.object({ type: name, displayName: name.optional() })),
  minimumSans: z.number().int().nonnegative().optional(),
  maximumSans: z.number().int().nonnegative().optional(),
  available: z.boolean().optional(),
});
const generated = z.object({ requestId: name, submissionId: name, keyExports: z.array(z.object({ role: name, encryptedText: name })).min(1) });
const statusCoordinates = { requestId: name, submissionId: name, authorityId: name, profileId: name,
  lossReported: z.boolean().optional(), signingState: name.optional(), issuanceRequestState: name.optional() };
const status = z.discriminatedUnion('state', [
  z.object({ ...statusCoordinates, state: z.literal('ACCEPTED') }),
  z.object({ ...statusCoordinates, state: z.literal('ISSUED'), credentialId: name, issuerId: name.optional(), pathId: name.optional() }),
  z.object({ ...statusCoordinates, state: z.literal('BLOCKED') }),
]);
const keyLoss = z.object({ outcome: z.enum(['BLOCKED', 'ALREADY_BLOCKED', 'ISSUANCE_STARTED']) });
const intake = z.object({
  submissions: z.array(z.object({ submissionId: name.regex(/^gcsr:[0-9a-f]{64}$/),
    authorityId: name, profileId: name, createdAt: name, lossReported: z.boolean().optional(), credentialId: name.optional() })),
  next: name.optional(),
});

/**
 * Builds the console route for the exact generated CSR request.
 * @param requestId - Browser-chosen request identifier.
 * @returns The result route with the request ID escaped as a path segment.
 */
export function generatedCsrPath(requestId: string): string {
  return `/requests/generated/${encodeURIComponent(requestId)}`;
}

/** Server-owned available generation parameters for one subject-key role. */
export type GeneratedCsrParameter = z.infer<typeof parameter>;
/** Effective generated-CSR policy at the selected authority and profile. */
export type GeneratedCsrSelection = z.infer<typeof selection>;
/** Exact values sent for a generated certification request. */
export interface GeneratedCsrSubmission {
  readonly version: 1;
  readonly requestId: string;
  readonly authorityId: string;
  readonly profileId: string;
  readonly policyCommitment: string;
  readonly subject: string;
  readonly sans: readonly { readonly type: string; readonly value: string }[];
  readonly keys: readonly {
    readonly role: string;
    readonly algorithm: string;
    readonly signature: string;
    readonly parameters: Readonly<Record<string, string | number | boolean>>;
  }[];
  readonly passphrase: string;
}

function contents(input: unknown): unknown {
  if (typeof input === 'object' && input !== null && 'result' in input) return input.result;
  return input;
}

/**
 * Reads the eligible receiving authorities and their available profiles.
 * @param signal - Optional cancellation signal.
 * @param afterAuthorityId - Cursor from the preceding authority page, if any.
 * @returns The authenticated generation target catalog.
 */
export async function listGeneratedCsrTargets(signal?: AbortSignal, afterAuthorityId?: string): Promise<z.infer<typeof catalog>> {
  const query = afterAuthorityId ? { afterAuthorityId } : undefined;
  const page = catalog.parse(contents(await request<unknown>(PATH, { query, signal })));
  if (page.nextAuthorityId && page.nextAuthorityId === afterAuthorityId) throw new Error('The receiving authority cursor did not advance.');
  return page;
}

/**
 * Reads a continuation of eligible profiles for the selected authority.
 * @param authorityId - Exact receiving authority from the target catalog.
 * @param afterProfileId - Cursor from the preceding profile page.
 * @param signal - Optional cancellation signal.
 * @returns The next scoped profile page.
 */
export async function listGeneratedCsrProfiles(authorityId: string, afterProfileId: string, signal?: AbortSignal): Promise<z.infer<typeof authority>> {
  const data = catalog.parse(contents(await request<unknown>(PATH, { query: { authorityId, afterProfileId }, signal })));
  const page = data.authorities[0];
  if (data.authorities.length !== 1 || !page || page.authorityId !== authorityId || page.nextProfileId === afterProfileId) {
    throw new Error('The certificate profile page does not match the receiving authority.');
  }
  return page;
}

/**
 * Reads the exact allowed algorithms and parameters for one authority and profile.
 * @param authorityId - Selected receiving authority.
 * @param profileId - Selected certificate profile.
 * @param signal - Optional cancellation signal.
 * @returns The effective policy commitment and key-role choices.
 */
export async function readGeneratedCsrSelection(authorityId: string, profileId: string, signal?: AbortSignal): Promise<GeneratedCsrSelection> {
  const data = selection.parse(contents(await request<unknown>(PATH, { query: { authorityId, profileId }, signal })));
  const unique = (values: readonly string[]) => new Set(values).size === values.length;
  if (!unique(data.roles.map(item => item.role)) || data.roles.some(item =>
    !unique(item.algorithms.map(option => option.algorithm)) ||
    item.algorithms.some(option => !unique(option.parameters.map(field => field.name)) ||
      !unique(option.signatures.map(signature => signature.id))))) {
    throw new Error('The server returned ambiguous key choices.');
  }
  return data;
}

/**
 * Makes a single submission without putting the passphrase or ciphertext in a query or mutation cache.
 * Checks that an immediate response is bound to the exact request and contains every selected role.
 * @param body - Immutable submission values, including the export passphrase.
 * @param signal - Optional cancellation signal for observing the response.
 * @returns The immediate encrypted result for the specified request.
 */
export async function submitGeneratedCsr(body: GeneratedCsrSubmission, signal?: AbortSignal): Promise<z.infer<typeof generated>> {
  const result = generated.parse(contents(await request<unknown>(PATH, { method: 'POST', body, signal })));
  const expectedRoles = new Set(body.keys.map(key => key.role));
  if (result.requestId !== body.requestId || result.keyExports.length !== expectedRoles.size ||
    result.keyExports.some(key => !expectedRoles.delete(key.role))) {
    throw new Error('The generated key export does not match the submission.');
  }
  return result;
}

/**
 * Reads only the durable receipt and public issuance status for the current requester.
 * @param requestId - Browser-chosen request identifier from the original submission.
 * @param signal - Optional cancellation signal.
 * @returns The accepted receipt or its issued certificate identity.
 */
export async function readGeneratedCsrStatus(requestId: string, signal?: AbortSignal): Promise<z.infer<typeof status>> {
  const result = status.parse(contents(await request<unknown>(`${PATH}/${encodeURIComponent(requestId)}`, { signal })));
  if (result.requestId !== requestId) throw new Error('The generated CSR status does not match the request.');
  return result;
}

/**
 * Reports missing or lost applicant keys using only the durable submission identity.
 * @param requestId - Browser-chosen request identifier from the original submission.
 * @returns Whether issuance was blocked or had already started.
 */
export async function reportGeneratedCsrKeyLoss(requestId: string): Promise<z.infer<typeof keyLoss>> {
  return keyLoss.parse(contents(await request<unknown>(`${PATH}/${encodeURIComponent(requestId)}/key-loss`,
    { method: 'POST', body: { version: 1 } })));
}

/**
 * Lists authorized generated submissions for an issuing authority.
 * @param authorityId - Receiving CA selected in the issuance form.
 * @param after - Cursor from the preceding response, if any.
 * @param signal - Optional cancellation signal.
 * @returns Public submission coordinates available to the issuing operator.
 */
export async function listGeneratedCsrIntake(authorityId: string, after?: string, signal?: AbortSignal): Promise<z.infer<typeof intake>> {
  const page = intake.parse(contents(await request<unknown>(`${PATH}/intake`, { query: { authorityId, after }, signal })));
  if ((page.next && page.next === after) || page.submissions.some(item => item.authorityId !== authorityId)) {
    throw new Error('The generated CSR intake page does not match the receiving authority.');
  }
  return page;
}

const ownedRequests = z.object({ requests: z.array(z.object({ requestId: name, profileId: name, createdAt: name })), next: name.optional() });

/** Reads the current requester's accepted CSR history.
 * @param after - Exclusive continuation cursor.
 * @param signal - Optional cancellation signal.
 * @returns Request links and their profile and creation metadata.
 */
export async function listOwnedGeneratedCsrs(after?: string, signal?: AbortSignal) {
  const page = ownedRequests.parse(contents(await request<unknown>(`${PATH}/mine`, { query: { after }, signal })));
  if (page.next && page.next === after) throw new Error('The generated CSR history cursor did not advance.');
  return page;
}

/** Reads generated requests awaiting initiation by the current operator.
 * @param after - Exclusive continuation cursor.
 * @param signal - Optional cancellation signal.
 * @returns Authorized requests and their bound issuance coordinates.
 */
export async function listPendingGeneratedCsrs(after?: string, signal?: AbortSignal) {
  const page = intake.parse(contents(await request<unknown>(`${PATH}/pending`, { query: { after }, signal })));
  if (page.next && page.next === after) throw new Error('The generated CSR queue cursor did not advance.');
  return page;
}
