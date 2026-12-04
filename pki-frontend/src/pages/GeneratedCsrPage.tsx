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

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link as RouterLink, useParams } from 'react-router-dom';
import { Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, Link, Stack, Typography } from '@mui/material';
import { readGeneratedCsrStatus, reportGeneratedCsrKeyLoss } from '@/api/generatedCsr';
import { ApiRequestError } from '@/api/client';
import { useGeneratedCsrExports } from '@/components/generatedCsrExportsContext';
import { GeneratedCsrResult } from '@/components/GeneratedCsrResult';
import { PageHeader } from '@/components/PageHeader';
import { useRealm } from '@/hooks/useRealm';

/**
 * Displays the generated request receipt and follows public certificate issuance.
 * @returns Request status, the route-scoped immediate export, and eventual public artifacts.
 */
export function GeneratedCsrPage() {
  const { requestId = '' } = useParams();
  return <GeneratedCsrDetails key={requestId} requestId={requestId} />;
}

function GeneratedCsrDetails({ requestId }: { readonly requestId: string }) {
  const immediate = useGeneratedCsrExports()?.activeExport;
  const [confirmLoss, setConfirmLoss] = useState(false);
  const status = useQuery({ queryKey: ['generatedCsr', 'status', requestId], enabled: Boolean(requestId),
    queryFn: ({ signal }) => readGeneratedCsrStatus(requestId, signal), retry: false,
    refetchInterval: query => query.state.data?.state === 'ACCEPTED' ? 5000 : false });
  const loss = useMutation({ mutationFn: () => reportGeneratedCsrKeyLoss(requestId), retry: false, onSuccess: () => { void status.refetch(); } });
  const realm = useRealm();
  const repository = realm.data?.publicRepository;
  const publicRepositoryBase = repository?.available === true && repository.basePath === '/public/v1'
    ? repository.basePath : undefined;
  const record = status.data;
  const blocked = record?.state === 'BLOCKED' || loss.data?.outcome === 'BLOCKED' || loss.data?.outcome === 'ALREADY_BLOCKED';
  const lossReported = record?.lossReported || loss.data !== undefined;
  const certificate = record?.state === 'ISSUED' ? record : undefined;
  const path = publicRepositoryBase && certificate?.issuerId && certificate.pathId
    ? `${publicRepositoryBase}/authorities/${encodeURIComponent(certificate.authorityId)}/issuers/${encodeURIComponent(certificate.issuerId)}/paths/${encodeURIComponent(certificate.pathId)}`
    : undefined;

  return <>
    <PageHeader title="Generated CSR" />
    <Stack spacing={2}>
      <Stack direction="row" spacing={2}>
        <Link component={RouterLink} to="/requests">Certificate requests</Link>
        <Button onClick={() => void status.refetch()} disabled={status.isFetching}>Refresh status</Button>
      </Stack>
      <Typography sx={{ overflowWrap: 'anywhere' }}>Request ID: {requestId}</Typography>
      {(record || immediate?.submissionId) && <Typography sx={{ overflowWrap: 'anywhere' }}>
        CSR submission ID: {record?.submissionId ?? immediate?.submissionId}
      </Typography>}
      {status.isLoading && <Typography role="status">Reading request status…</Typography>}
      {status.isError && <Alert severity="warning">
        {status.error instanceof ApiRequestError && status.error.status === 404
          ? 'No accepted CSR is available for this request ID.'
          : 'This request could not be read. Keep its ID and refresh status to check whether it was accepted.'}
      </Alert>}
      {record?.state === 'ACCEPTED' && !blocked && <Alert severity="info">The CSR was accepted and is waiting for issuance.</Alert>}
      {record?.state === 'ACCEPTED' && record.issuanceRequestState &&
        <Typography>Issuance request: {record.issuanceRequestState.replaceAll('_', ' ').toLowerCase()}</Typography>}
      {record?.state === 'ACCEPTED' && record.signingState &&
        <Typography>Signing: {record.signingState.replaceAll('_', ' ').toLowerCase()}</Typography>}
      {certificate && <Alert severity="success">Certificate issued.</Alert>}
      {blocked && <Alert severity="warning">Issuance is blocked for this request following a key loss report.</Alert>}
      {lossReported && !blocked && <Alert severity="warning">
        Issuance has started. Contact the PKI operator to check status or request revocation.
      </Alert>}
      {loss.isError && <Alert severity="error">The key loss report could not be confirmed. Refresh status or contact the PKI operator.</Alert>}
      <GeneratedCsrResult keyExports={!blocked && !lossReported && immediate?.requestId === requestId ? immediate.keyExports : undefined}
        credentialId={certificate?.credentialId} publicRepositoryBase={publicRepositoryBase} />
      {path ? <Link href={path}>Open exact issuer path</Link> : certificate?.pathId &&
        <Typography sx={{ overflowWrap: 'anywhere' }}>Issuer path ID: {certificate.pathId}</Typography>}
      {record && !blocked && !lossReported && <Button color="warning" sx={{ alignSelf: 'start' }}
        disabled={loss.isPending} onClick={() => setConfirmLoss(true)}>Report key loss</Button>}
      <Dialog open={confirmLoss} onClose={() => setConfirmLoss(false)} aria-labelledby="generated-csr-key-loss-title">
        <DialogTitle id="generated-csr-key-loss-title">Report key loss</DialogTitle>
        <DialogContent>Report that you no longer have all the private keys for this request.</DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmLoss(false)}>Cancel</Button>
          <Button color="warning" onClick={() => { setConfirmLoss(false); loss.mutate(); }}>Confirm key loss</Button>
        </DialogActions>
      </Dialog>
    </Stack>
  </>;
}
