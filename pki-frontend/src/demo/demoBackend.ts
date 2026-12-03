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

import type { Transport, TransportRequest, TransportResponse } from '@/api/transport';
import type { SigningCompletedResult } from '@/api/types';
import type { OperationSpec } from '@/api/operationSchema';
import type { AdministrativeRequest, AdministrativeRequestSubmission } from '@/api/administrativeRequests';
import { operationSpec } from '@/api/operationCatalog';
import { decodeProfileDocument, encodeProfileDocument, prepareProfileDocument } from '@/api/certificateProfileDocument';
import { changeProfileField, newCertificateProfile, profileFields, type ProfileObject } from '@/api/certificateProfileSchema';
import { createDemoState, demoId, type DemoState } from '@/demo/demoData';
import { discoverableOperations, roleCanInvoke, type DemoRole } from '@/demo/roles';

const REALM = {
  realmId: 'demo',
  displayName: 'ZeroEcho Demo Realm',
  authorityExposure: 'PUBLIC',
  authorityCreationPermitted: true, publicRepository: { available: false },
};

/** Operation id -> demo collection whose contents a list operation returns. */
const LIST_MAP: Record<string, string> = {
  'ca.list': 'authorities',
  'request.list': 'requests',
  'credential.search': 'credentials',
  'credential.list': 'credentials',
  'issuer.generation.list': 'generations',
  'security.disclosure.capability.list': 'capabilities',
  'issuer.path.list': 'chainPaths',
  'publication.list': 'publications',
  'inventory.status': 'statusObjects',
  'revocation.history': 'revocationHistory',
  'revocation.snapshot': 'revocations',
  'credential.confirmation.pending.list': 'pendingConfirmations',
  'security.principal.list': 'principals',
  'security.role-template.list': 'roleTemplates',
  'security.role-assignment.list': 'roleAssignments',
  'security.grant.list': 'grants',
  'security.approval.list': 'approvals',
  'security.break-glass.list': 'breakGlass',
  'security.audit.search': 'auditRecords',
  'repository.alias.list': 'repositoryAliases',
  'acme.directory.list': 'acmeDirectories',
  'acme.account.list': 'acmeAccounts',
  'ocsp.responder.list': 'ocspResponders',
  'scep.endpoint.list': 'scepEndpoints',
  'cmp.endpoint.list': 'cmpEndpoints',
  'est.endpoint.list': 'estEndpoints',
  'enrollment.profile.list': 'enrollmentProfiles',
  'algorithm.binding.list': 'algorithmBindings',
};

/** Mutating create/register ops -> collection to append a new record to. */
const CREATE_MAP: Record<string, string> = {
  'ca.create': 'authorities',
  'ca.intermediate.create': 'authorities',
  'request.import': 'requests',
  'credential.issue': 'credentials',
  'security.principal.register': 'principals',
  'security.role-assignment.create': 'roleAssignments',
  'security.grant.create': 'grants',
  'security.approval.request': 'approvals',
  'security.break-glass.create': 'breakGlass',
  'acme.directory.register': 'acmeDirectories',
  'ocsp.responder.register': 'ocspResponders',
  'scep.endpoint.register': 'scepEndpoints',
  'cmp.endpoint.register': 'cmpEndpoints',
  'est.endpoint.register': 'estEndpoints',
  'enrollment.profile.register': 'enrollmentProfiles',
  'enrollment.profile.update': 'enrollmentProfiles',
  'publication.register': 'publications',
};

function durableRequestSupported(spec: OperationSpec) {
  return !spec.read && !spec.id.startsWith('security.approval.') && !spec.id.startsWith('backup.')
    && (spec.approval === 'NONE' || ['ca.create', 'ca.intermediate.create'].includes(spec.id));
}

function descriptorOf(spec: OperationSpec) {
  return {
    operation: spec.id,
    family: spec.family,
    mutating: !spec.read,
    durableRequest: durableRequestSupported(spec),
    resourceType: spec.family === 'SERVER_CONTROL_OPERATION' ? 'REALM' : 'AUTHORITY',
    approval: spec.approval,
    dataView: 'METADATA_REDACTED',
  };
}

function json(status: number, body: unknown, extraHeaders: Record<string, string> = {}): TransportResponse {
  return {
    status,
    headers: { 'content-type': 'application/json', ...extraHeaders },
    body: JSON.stringify(body),
  };
}

function envelope(operation: string, status: string, result: unknown, failure: unknown = null) {
  return { version: 1, requestId: demoId('req'), operation, status, result, failure };
}

function hexCommitment(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function idField(args: Record<string, unknown>): string {
  for (const key of ['caId', 'credentialId', 'requestId', 'publicationId', 'statusObjectId', 'pathId', 'issuerId',
    'principalId', 'grantId', 'assignmentId', 'approvalId', 'breakGlassId', 'directoryId', 'accountId',
    'responderId', 'authorityId', 'objectId', 'profileId', 'bindingId', 'label', 'id']) {
    if (typeof args[key] === 'string') return args[key] as string;
  }
  return demoId('obj');
}

function cursorPage(items: Record<string, unknown>[], key: string, args: Record<string, unknown>) {
  const sorted = items.filter((item) => !args.after || String(item[key]) > String(args.after))
    .sort((a, b) => String(a[key]) < String(b[key]) ? -1 : String(a[key]) > String(b[key]) ? 1 : 0);
  const limit = Number(args.limit ?? 100), page = sorted.slice(0, limit), truncated = sorted.length > limit;
  return { items: page, count: page.length, truncated, ...(truncated ? { nextCursor: String(page.at(-1)?.[key]) } : {}) };
}

function seedDemoProfiles(profiles: Record<string, unknown>[]) {
  const draft = newCertificateProfile();
  const type = profileFields(draft).find(control => control.key === 'certificateType')!;
  const root = changeProfileField(draft, type, 'ROOT_CA', profileFields);
  const extendedKeyUsages: Record<string, string> = {
    serverAuth: '1.3.6.1.5.5.7.3.1', clientAuth: '1.3.6.1.5.5.7.3.2', codeSigning: '1.3.6.1.5.5.7.3.3',
  };
  for (const profile of profiles) {
    const eku = extendedKeyUsages[String(profile.eku)];
    const defaults: ProfileObject = eku ? {
      ...draft,
      leafCertificate: { ...(draft.leafCertificate as ProfileObject), extendedKeyUsage: [eku] },
      confirmationPolicy: {
        ...(draft.confirmationPolicy as ProfileObject),
        policyCommitment: '4933b3d9a9dd31b972d5835884ed8d331928e6ac0feb802d28ab9a30',
      },
    } : root;
    const document = {
      ...defaults, profileId: String(profile.profileId), profileVersion: Number(profile.profileVersion),
      displayName: String(profile.displayName ?? 'Code signing certificate'), maxValidity: String(profile.maximumValidity ?? defaults.maxValidity),
    };
    Object.assign(profile, profileMetadata(document), { document: encodeProfileDocument(document), canonicalSha256: hexCommitment() });
  }
}

class DemoProfileError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(code);
  }
}

function profileMetadata(document: ProfileObject): Record<string, unknown> {
  return {
    profileId: document.profileId, profileVersion: document.profileVersion, certificateType: document.certificateType,
    formatId: document.formatId, displayName: document.displayName, maximumValidity: document.maxValidity,
    publicKeyAlgorithms: (document.leafCertificate as ProfileObject | undefined)?.allowedKeyAlgorithms ?? [],
    x509BindingPolicies: [(document.algorithmBindings as ProfileObject | undefined)?.mode ?? 'STANDARD_ONLY'],
  };
}

function profileReference(profile: Record<string, unknown>) {
  return { profileId: profile.profileId, profileVersion: profile.profileVersion, canonicalSha256: profile.canonicalSha256 };
}

function validateProfile(args: Record<string, unknown>): ProfileObject {
  let document: ProfileObject;
  try {
    if (typeof args.document !== 'string') throw new Error('Missing document');
    document = decodeProfileDocument(args.document);
  } catch {
    throw new DemoProfileError('PROFILE_DOCUMENT_INVALID', 400);
  }
  if (typeof document.profileId !== 'string' || !document.profileId.trim()
      || typeof document.displayName !== 'string' || !document.displayName.trim()
      || typeof document.profileVersion !== 'number' || !Number.isSafeInteger(document.profileVersion) || document.profileVersion < 1
      || !['END_ENTITY', 'ROOT_CA', 'INTERMEDIATE_CA', 'CROSS_CA'].includes(String(document.certificateType))
      || !['NONE', 'SINGLE', 'THRESHOLD'].includes(String(document.approvalRequirement))) {
    throw new DemoProfileError('PROFILE_DOCUMENT_INVALID', 400);
  }
  const policy = document.confirmationPolicy;
  if (document.certificateType === 'END_ENTITY') {
    if (typeof policy !== 'object' || Array.isArray(policy) || policy === null) {
      throw new DemoProfileError('PROFILE_DOCUMENT_INVALID', 400);
    }
    if (args.derivePolicyCommitment === true && !Object.hasOwn(policy, 'policyCommitment')) {
      // The demo simulates commitments in local state. The live server validates and derives its canonical digest.
      return { ...document, confirmationPolicy: { ...policy, policyCommitment: hexCommitment() } };
    }
    if (args.derivePolicyCommitment === true || !/^[0-9a-f]{64}$/.test(String(policy.policyCommitment))) {
      throw new DemoProfileError('PROFILE_DOCUMENT_INVALID', 400);
    }
  }
  return document;
}

function profileOperation(spec: OperationSpec, args: Record<string, unknown>, profiles: Record<string, unknown>[]) {
  if (spec.id === 'profile.list-all') {
    const selection = new Map<string, Record<string, unknown>>();
    for (const profile of profiles) {
      const id = String(profile.profileId);
      if (!selection.has(id) || profile.active) selection.set(id, profile);
    }
    const entries = Array.from(selection.values(), ({ profileId, profileVersion, displayName, certificateType, formatId, active }) => ({
      profileId, ...(active ? { activeVersion: profileVersion, displayName, certificateType, formatId } : {}),
    }));
    const page = cursorPage(entries, 'profileId', args);
    return { profiles: page.items, count: page.count, truncated: page.truncated, ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}) };
  }
  if (spec.id === 'profile.list') {
    const versions = profiles.filter(profile => profile.profileId === args.profileId)
      .sort((a, b) => Number(a.profileVersion) - Number(b.profileVersion));
    const active = versions.find(profile => profile.active);
    return { profileId: args.profileId, versions: versions.map(({ document: _document, ...metadata }) => metadata),
      count: versions.length, ...(active ? { activeVersion: active.profileVersion } : {}) };
  }
  if (spec.id === 'profile.inspect' || spec.id === 'profile.activate') {
    const selected = profiles.find(profile => profile.profileId === args.profileId && profile.profileVersion === args.profileVersion);
    if (!selected) throw new DemoProfileError('PROFILE_VERSION_NOT_FOUND', 404);
    if (spec.id === 'profile.inspect') return selected;
    for (const profile of profiles) if (profile.profileId === selected.profileId) profile.active = profile === selected;
    return profileReference(selected);
  }
  const document = validateProfile(args);
  if (spec.id === 'profile.validate') return { valid: true, formatId: document.formatId, certificateType: document.certificateType };
  const encoded = encodeProfileDocument(document);
  const existing = profiles.filter(profile => profile.profileId === document.profileId);
  const sameVersion = existing.find(profile => profile.profileVersion === document.profileVersion);
  if (sameVersion?.active && typeof sameVersion.document === 'string') {
    const sameDocument = args.derivePolicyCommitment === true
      ? prepareProfileDocument(sameVersion.document) === prepareProfileDocument(encoded)
      : sameVersion.document === encoded;
    if (sameDocument) return profileReference(sameVersion);
  }
  if (existing.some(profile => Number(profile.profileVersion) >= Number(document.profileVersion))) {
    throw new DemoProfileError('PROFILE_VERSION_CONFLICT', 409);
  }
  const active = document.approvalRequirement === 'NONE';
  const record = { ...profileMetadata(document), active, document: encoded, canonicalSha256: hexCommitment() };
  if (active) for (const profile of existing) profile.active = false;
  profiles.push(record);
  return profileReference(record);
}

const PROFILE_OPERATIONS = new Set(['profile.list-all', 'profile.list', 'profile.inspect', 'profile.validate', 'profile.register', 'profile.activate']);

function dispatch(spec: OperationSpec, args: Record<string, unknown>, state: DemoState): unknown {
  if (PROFILE_OPERATIONS.has(spec.id)) return profileOperation(spec, args, state.profiles ??= []);
  if (spec.id === 'configuration.choices') return { value: {
    formats: [{ formatId: 'x509', displayName: 'X.509 certificate', subjectInput: { label: 'Distinguished name', help: 'Use attribute=value syntax, for example CN=Example Root CA. Full profile rules are checked by the server.', placeholder: 'CN=Example Root CA', pattern: String.raw`^\s*(?:[A-Za-z][A-Za-z0-9-]*|[0-9]+(?:\.[0-9]+)+)\s*=.*$` } }],
    signingProviders: [{ providerId: 'local', displayName: 'Local signing provider' }],
    publicationTargets: [{ targetType: 'FILESYSTEM', targetId: 'public-repository', displayName: 'Public repository' }],
    keys: cursorPage([
      { keyRef: 'local:root.prv', displayName: 'Root CA key (EC P-384)' },
      { keyRef: 'local:issuing.prv', displayName: 'Issuing CA key (EC P-256)' },
      { keyRef: 'local:root-mldsa.prv', displayName: 'Root CA PQC key (ML-DSA-65)' },
      { keyRef: 'local:issuing-mldsa.prv', displayName: 'Issuing CA PQC key (ML-DSA-44)' },
      { keyRef: 'local:alt-slhdsa.prv', displayName: 'Alt-signature PQC key (SLH-DSA-SHA2-128s)' },
    ], 'keyRef', args),
    algorithms: [
      { algorithmId: 'SHA256withECDSA', displayName: 'ECDSA with SHA-256 (classic)' },
      { algorithmId: 'SHA384withECDSA', displayName: 'ECDSA with SHA-384 (classic)' },
      { algorithmId: 'SHA256withRSA', displayName: 'RSA PKCS#1 with SHA-256 (classic)' },
      { algorithmId: 'SHA256withRSAandMGF1', displayName: 'RSA-PSS with SHA-256 (classic)' },
      { algorithmId: 'ML-DSA-44', displayName: 'ML-DSA-44 (FIPS 204, ~128-bit)' },
      { algorithmId: 'ML-DSA-65', displayName: 'ML-DSA-65 (FIPS 204, ~192-bit)' },
      { algorithmId: 'ML-DSA-87', displayName: 'ML-DSA-87 (FIPS 204, ~256-bit)' },
      { algorithmId: 'SLH-DSA-SHA2-128s', displayName: 'SLH-DSA-SHA2-128s (FIPS 205)' },
      { algorithmId: 'SLH-DSA-SHA2-192s', displayName: 'SLH-DSA-SHA2-192s (FIPS 205)' },
      { algorithmId: 'SLH-DSA-SHA2-256s', displayName: 'SLH-DSA-SHA2-256s (FIPS 205)' },
    ],
    acmeChallengeProviders: [{ providerId: 'dns', displayName: 'DNS challenge service', challengeTypes: ['DNS_01'] }],
    acmeEabProviders: [{ providerId: 'accounts', displayName: 'External account service' }],
  } };
  if (spec.id === 'credential.confirmation.challenge.issue') return {
    credentialId: args.credentialId, expectedLifecycleRevision: 1,
    expectedLifecycleRecordCommitment: 'a'.repeat(64), expectedChallengeRecordCommitment: hexCommitment(),
    proofSuiteId: 'demo', expiresAt: new Date(Date.now() + 300000).toISOString(), maximumResponseBytes: 4096,
    presentation: { message: 'Demonstration challenge' },
  };
  const listKey = LIST_MAP[spec.id];
  if (listKey) {
    let items = state[listKey] ?? [];
    for (const name of ['profileId', 'issuerId', 'objectId', 'state', 'requesterPrincipalId', 'targetOperationId']) {
      const key = name === 'requesterPrincipalId' ? 'requesterId' : name === 'targetOperationId' ? 'operation' : name;
      if (args[name]) items = items.filter((item) => item[key] === args[name]);
    }
    if (spec.id === 'credential.search' || spec.id === 'credential.list' || spec.id === 'issuer.generation.list') items = items.filter((item) => item.authorityId === args.__authorityId);
    if (spec.id === 'inventory.status') items = items.filter((item) => item.issuerCaId === args.issuerCaId);
    if (spec.id === 'security.role-template.list') return { value: items };
    if (spec.id === 'security.audit.search') return { value: { events: items, count: items.length } };
    if (spec.id === 'issuer.path.list') return { paths: items, count: items.length };
    const idKeys: Record<string, string> = { authorities: 'caId', requests: 'requestId', credentials: 'credentialId', generations: 'issuerId', publications: 'publicationId', statusObjects: 'statusObjectId', algorithmBindings: 'bindingId', capabilities: 'capabilityId' };
    if (idKeys[listKey]) {
      const page = cursorPage(items, idKeys[listKey]!, args);
      if (listKey === 'capabilities') return { value: page };
      const key = listKey === 'algorithmBindings' ? 'bindings' : listKey;
      return { [key]: page.items, count: page.count, truncated: page.truncated, ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}), ...(listKey === 'algorithmBindings' ? { registryCommitment: 'b'.repeat(64) } : {}) };
    }
    if (spec.family === 'SERVER_CONTROL_OPERATION') {
      const offset = Number(args.offset ?? 0), limit = Number(args.limit ?? 100);
      const page = items.slice(offset, offset + limit);
      return { value: { items: page, count: page.length, hasMore: offset + limit < items.length, nextOffset: offset + page.length } };
    }
    return { [listKey]: items, count: items.length };
  }

  const createKey = CREATE_MAP[spec.id];
  if (createKey) {
    const id = idField(args);
    const record = { ...args, id, createdAt: new Date().toISOString(), state: 'ACTIVE' };
    (state[createKey] ??= []).push(record);
    return { created: id, record };
  }

  if (spec.id.includes('.inspect') || spec.id === 'ca.inspect' || spec.id === 'credential.inspect') {
    const wantedId = idField(args);
    const collection = spec.id === 'repository.alias.inspect' ? 'repositoryAliases' : spec.id === 'algorithm.binding.inspect' ? 'algorithmBindings' : undefined;
    for (const key of collection ? [collection] : Object.keys(state)) {
      const found = state[key]?.find((r) => Object.values(r).includes(wantedId) && (args.type === undefined || r.type === args.type) && (args.profileVersion === undefined || r.profileVersion === args.profileVersion));
      if (found) return spec.family === 'SERVER_CONTROL_OPERATION' ? { value: found } : found;
    }
    return { ...args, note: 'Synthetic demo record' };
  }

  if (spec.read) {
    return { ...args, result: 'ok', note: 'Demo read result' };
  }

  // Generic mutating outcome: echo and mark ok.
  return { ok: true, applied: args };
}

/**
 * Creates an in-browser transport that answers the admin API from an in-memory
 * dataset, filtered by the active demo persona.
 * @param getRole - Returns the persona to use for each request.
 * @returns Transport backed by isolated, mutable demo state.
 */
export function createDemoTransport(getRole: () => DemoRole): Transport {
  const state = createDemoState();
  seedDemoProfiles(state.profiles ?? []);
  // Demo-only receipt state; the production client keeps no workflow registry.
  const signing = new Map<string, { spec: OperationSpec; result: SigningCompletedResult }>();

  const work = new Map<string, { intent: AdministrativeRequestSubmission; record: AdministrativeRequest; owner: DemoRole }>();
  const runWork = (entry: { intent: AdministrativeRequestSubmission; record: AdministrativeRequest }) => {
    if (entry.record.state !== 'READY') return;
    entry.record.state = 'RUNNING'; entry.record.updatedAt = new Date().toISOString();
    try {
      const spec = operationSpec(entry.intent.operation)!;
      const result = dispatch(spec, { ...entry.intent.arguments, __authorityId: entry.intent.authorityId }, state);
      entry.record.result = typeof result === 'object' && result !== null ? result as Record<string, unknown> : { value: result };
      if (spec.family === 'SIGNING_OPERATION') entry.record.signingOperationId = demoId('sign');
      entry.record.state = 'SUCCEEDED';
    } catch (error) {
      entry.record.state = 'FAILED';
      entry.record.failureCode = error instanceof DemoProfileError ? error.code : 'DEMO_OPERATION_FAILED';
    }
    entry.record.updatedAt = new Date().toISOString();
  };
  return async (req: TransportRequest): Promise<TransportResponse> => {
    const role = getRole();
    const path = req.path.split('?')[0] ?? req.path;

    // Simulate light latency so loading states are visible.
    await new Promise((r) => setTimeout(r, 120));

    if (req.method === 'POST' && path === '/admin/v1/requests') {
      let intent: AdministrativeRequestSubmission;
      try { intent = JSON.parse(req.body ?? '{}') as AdministrativeRequestSubmission; } catch { return json(400, { error: 'INVALID_REQUEST' }); }
      const spec = operationSpec(intent.operation);
      if (intent.version !== 1 || typeof intent.requestId !== 'string' || !intent.requestId || !intent.arguments || !spec || !durableRequestSupported(spec)) return json(400, { error: 'REQUEST_OPERATION_UNSUPPORTED' });
      if (!roleCanInvoke(role, spec)) return json(403, { error: 'AUTHORIZATION_DENIED' });
      const old = work.get(intent.requestId);
      if (old) return old.owner === role && JSON.stringify(old.intent) === JSON.stringify(intent)
        ? json(202, envelope('administrative.request.submit', 'PENDING', old.record)) : json(409, { error: 'REQUEST_ID_CONFLICT' });
      const now = new Date().toISOString();
      const record: AdministrativeRequest = { requestId: intent.requestId, operation: intent.operation, requesterPrincipalId: role, summary: typeof intent.arguments.subjectRef === 'string' ? intent.arguments.subjectRef.slice(0, 256) : intent.operation,
        state: spec.approval === 'NONE' ? 'READY' : 'WAITING_APPROVAL', createdAt: now, updatedAt: now,
        ...(intent.deadline ? { executionTimeout: intent.deadline } : {}), target: { arguments: intent.arguments, ...(intent.authorityId ? { authorityId: intent.authorityId } : {}) } };
      if (record.state === 'WAITING_APPROVAL') {
        record.approvalId = `demo-approval-${intent.requestId}`;
        (state.approvals ??= []).push({ approvalId: record.approvalId, administrativeRequestId: record.requestId, operation: intent.operation, requesterId: role, state: 'PENDING', createdAt: now });
      }
      const entry = { intent, record, owner: role }; work.set(intent.requestId, entry);
      const response = json(202, envelope('administrative.request.submit', 'PENDING', record));
      if (record.state === 'READY') queueMicrotask(() => runWork(entry));
      return response;
    }
    if (req.method === 'GET' && path === '/admin/v1/requests') {
      const offset = Number(req.query?.offset ?? 0), limit = Number(req.query?.limit ?? 25);
      const records = [...work.values()].filter(entry => (entry.owner === role || role === 'ADMINISTRATOR') && (!req.query?.state || entry.record.state === req.query.state) && (!req.query?.operation || entry.record.operation === req.query.operation)).map(entry => {
        const { target: _target, result: _result, ...summary } = entry.record; return summary;
      });
      return json(200, envelope('administrative.request.list', 'SUCCEEDED', { requests: records.slice(offset, offset + limit), nextOffset: offset + limit, hasMore: offset + limit < records.length }));
    }
    if (req.method === 'GET' && path.startsWith('/admin/v1/requests/')) {
      const entry = work.get(decodeURIComponent(path.slice('/admin/v1/requests/'.length)));
      if (!entry || (entry.owner !== role && role !== 'ADMINISTRATOR')) return json(404, { error: 'REQUEST_NOT_FOUND' });
      return json(200, envelope('administrative.request.inspect', 'SUCCEEDED', entry.record));
    }

    if (req.method === 'GET' && path === '/admin/v1/realm') return json(200, envelope('realm.inspect', 'SUCCEEDED', REALM));
    if (req.method === 'GET' && path === '/health/live') return json(200, { status: 'LIVE' });
    if (req.method === 'GET' && path === '/health/ready') return json(200, { status: 'READY' });

    if (req.method === 'GET' && path === '/admin/v1/operations') {
      const ops = discoverableOperations(role).map(descriptorOf);
      return json(200, envelope('operation.list', 'SUCCEEDED', { count: ops.length, operations: ops }));
    }

    if (req.method === 'GET' && path.startsWith('/admin/v1/operations/')) {
      const id = decodeURIComponent(path.substring('/admin/v1/operations/'.length));
      const spec = operationSpec(id);
      if (!spec) return json(404, { error: 'unknown operation' });
      return json(200, descriptorOf(spec));
    }

    if (req.method === 'GET' && path.startsWith('/admin/v1/signing-operations/')) {
      const id = decodeURIComponent(path.substring('/admin/v1/signing-operations/'.length));
      const receipt = signing.get(id);
      if (!receipt || !roleCanInvoke(role, receipt.spec)) {
        return json(404, envelope('operation', 'FAILED', null, {
          classification: 'NOT_FOUND', code: 'OPERATION_NOT_FOUND', messageKey: 'OPERATION_NOT_FOUND',
          recoveryRequired: false, reconciliationRequired: false,
        }));
      }
      return json(200, envelope('signing.operation', 'SUCCEEDED', receipt.result));
    }

    if (req.method === 'POST' && path.startsWith('/admin/v1/operations/')) {
      const id = decodeURIComponent(path.substring('/admin/v1/operations/'.length));
      const spec = operationSpec(id);
      if (!spec) return json(400, envelope(id, 'FAILED', null, { classification: 'VALIDATION', code: 'UNKNOWN_OPERATION', messageKey: 'Operation is not exposed', recoveryRequired: false, reconciliationRequired: false }));

      if (!roleCanInvoke(role, spec)) {
        return json(403, envelope(id, 'FAILED', null, { classification: 'DENIED', code: 'AUTHORIZATION_DENIED', messageKey: 'NO_MATCHING_GRANT', recoveryRequired: false, reconciliationRequired: false }));
      }

      const body = req.body ? (JSON.parse(req.body) as { approvalId?: string; authorityId?: string; arguments?: Record<string, unknown> }) : {};
      const args = body.arguments ?? {};

      if (spec.approval === 'HIGH_RISK' && !body.approvalId) {
        return json(409, envelope(id, 'APPROVAL_REQUIRED', { operationCommitment: hexCommitment() }, {
          classification: 'APPROVAL_REQUIRED', code: 'APPROVAL_REQUIRED', messageKey: 'APPROVAL_REQUIRED',
          recoveryRequired: false, reconciliationRequired: false,
        }));
      }

      if (['security.approval.approve', 'security.approval.reject'].includes(id)) {
        const approval = state.approvals?.find(value => value.approvalId === args.approvalId);
        if (!approval) return json(404, { error: 'APPROVAL_NOT_FOUND' });
        if (approval.requesterId === role && role !== 'ADMINISTRATOR') return json(403, { error: 'REQUESTER_SEPARATION' });
        if (typeof args.justification !== 'string' || !args.justification.trim()) return json(400, { error: 'JUSTIFICATION_REQUIRED' });
        approval.state = id.endsWith('.approve') ? 'APPROVED' : 'REJECTED';
        const entry = typeof approval.administrativeRequestId === 'string' ? work.get(approval.administrativeRequestId) : undefined;
        if (entry && entry.record.state === 'WAITING_APPROVAL') {
          entry.record.state = approval.state === 'APPROVED' ? 'READY' : 'REJECTED'; entry.record.updatedAt = new Date().toISOString();
          if (entry.record.state === 'READY') queueMicrotask(() => runWork(entry));
        }
        return json(200, envelope(id, 'SUCCEEDED', { value: approval }));
      }
      let result: unknown;
      try {
        result = dispatch(spec, { ...args, __authorityId: body.authorityId }, state);
      } catch (error) {
        if (!(error instanceof DemoProfileError)) throw error;
        const classification = error.status === 404 ? 'NOT_FOUND' : 'VALIDATION';
        return json(error.status, envelope(id, 'FAILED', null, { classification, code: error.code,
          messageKey: error.code, recoveryRequired: false, reconciliationRequired: false }));
      }
      if (spec.family === 'SIGNING_OPERATION') {
        const operationId = demoId('sign');
        const kind = id.startsWith('ca.') ? 'CA' : id === 'status.generate' ? 'STATUS' : 'ISSUANCE';
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(result)));
        const completed: SigningCompletedResult = {
          operationId, kind, encoding: kind === 'STATUS' ? 'UTF8' : 'DER',
          resultSha256: Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join(''),
          ...(kind === 'STATUS' ? { statusObjectId: demoId('status') } : { credentialId: demoId('cred') }),
        };
        signing.set(operationId, { spec, result: completed });
        return json(202, envelope(id, 'PENDING', { operationId }), {
          location: `/admin/v1/signing-operations/${encodeURIComponent(operationId)}`,
        });
      }
      return json(200, envelope(id, 'SUCCEEDED', result));
    }

    if (req.method === 'GET' && path === '/public/v1/authorities') {
      return json(200, { authorities: state['authorities'], count: state['authorities']?.length ?? 0 });
    }

    return json(404, { error: 'not found', path });
  };
}
