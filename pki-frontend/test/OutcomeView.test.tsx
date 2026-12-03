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

import { act, fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import * as Outcomes from '@/components/operation/OutcomeView';
import type { OperationEnvelope } from '@/api/types';
import type * as Results from '@/components/ResultView';
import { encodeProfileDocument } from '@/api/certificateProfileDocument';
import { newCertificateProfile } from '@/api/certificateProfileSchema';

const renderer = vi.hoisted(() => {
  let release!: () => void;
  let complete!: () => void;
  const ready = new Promise<void>((resolve) => { release = resolve; });
  const loaded = new Promise<void>((resolve) => { complete = resolve; });
  return { ready, loaded, release: () => release(), complete: () => complete() };
});

// Control the chunk boundary while retaining the real dashboard result renderer.
vi.mock('@/components/ResultView', async (original) => {
  await renderer.ready;
  const module = await original<typeof Results>();
  renderer.complete();
  return module;
});

const pending: OperationEnvelope = {
  version: 1, requestId: 'r', operation: 'credential.issue', status: 'PENDING', result: { operationId: 'sign:1' }, failure: null,
};

describe('operation outcomes', () => {
  it('uses the read-only certificate profile view for the inspect response', () => {
    const document = encodeProfileDocument({ ...newCertificateProfile(), profileId: 'server-tls', displayName: 'TLS policy' });
    render(<Outcomes.OutcomeView outcome={{ kind: 'succeeded', envelope: { ...pending, operation: 'profile.inspect',
      status: 'SUCCEEDED', result: { document }, failure: null } }} />);
    expect(screen.getByRole('region', { name: 'Certificate profile details' })).toBeVisible();
    expect(screen.getByRole('heading', { name: 'TLS policy' })).toBeVisible();
    expect(screen.getByRole('heading', { name: 'Subject alternative names' })).toBeVisible();
    expect(screen.queryByText(document)).not.toBeInTheDocument();
  });
  it('preserves dashboard zero and exposes unavailable and failed measurements separately', async () => {
    render(<Outcomes.OutcomeView outcome={{ kind: 'succeeded', envelope: { ...pending, operation: 'dashboard.server', status: 'SUCCEEDED',
      result: { approvalPendingTotal: 0, metricStates: {
        approvalPendingTotal: { state: 'AVAILABLE' },
        statusScheduleWorkerRunning: { state: 'UNAVAILABLE', reason: 'NOT_CONFIGURED' },
        auditProjectionFailureTotal: { state: 'FAILED', reason: 'COLLECTION_FAILED' },
      } } } }} />);
    expect(screen.getByText(/"approvalPendingTotal": 0/, { selector: 'pre' })).toBeVisible();
    await act(async () => { renderer.release(); await renderer.loaded; });
    expect(await screen.findByText('0')).toBeVisible();
    expect(screen.queryByText(/"approvalPendingTotal": 0/, { selector: 'pre' })).not.toBeInTheDocument();
    expect(screen.getByText(/UNAVAILABLE/)).toBeVisible();
    expect(screen.getByText(/COLLECTION_FAILED/)).toBeVisible();
    expect(screen.getAllByText('0')).toHaveLength(1);
  });
  it('keeps the receipt visible with a local polling error and can check the same operation', () => {
    const check = vi.fn();
    render(<Outcomes.OutcomeView outcome={{ kind: 'pending', envelope: pending, operationId: 'sign:1', pollingError: 'Connection lost' }} onCheckStatus={check} />);
    expect(screen.getByText('Operation: sign:1')).toBeVisible();
    expect(screen.getByText('Connection lost')).toBeVisible();
    expect(screen.getByText(/does not cancel/)).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Check status' }));
    expect(check).toHaveBeenCalledOnce();
  });
  it('shows reconciliation on a failed outcome without offering approval', () => {
    render(<Outcomes.OutcomeView outcome={{ kind: 'failed', envelope: { ...pending, status: 'FAILED', result: null,
      failure: { code: 'OUTCOME_UNKNOWN', classification: 'EXTERNAL_OUTCOME_UNKNOWN', messageKey: 'OUTCOME_UNKNOWN', recoveryRequired: false, reconciliationRequired: true } } }} />);
    expect(screen.getByText('reconciliation required')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Create approval' })).not.toBeInTheDocument();
  });
});
