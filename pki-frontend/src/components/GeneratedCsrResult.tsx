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
import { Alert, Box, Button, Link, Paper, Stack, Typography } from '@mui/material';

/** Text-armored encrypted export for one requester-owned key role. */
export interface ApplicantKeyExport {
  readonly role: string;
  readonly encryptedText: string;
}

interface ResultProps {
  /** The immediate response's encrypted exports, held only in the active result view. */
  readonly keyExports?: readonly ApplicantKeyExport[];
  /** Durable ID from the completed issuance record for this exact submission. */
  readonly credentialId?: string;
  /** Same-origin public repository base confirmed for this console endpoint. */
  readonly publicRepositoryBase?: '/public/v1';
}

function KeyExport({ role, encryptedText }: ApplicantKeyExport) {
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'failed'>('idle');

  async function copy() {
    try {
      await navigator.clipboard.writeText(encryptedText);
      setCopyStatus('copied');
    } catch {
      setCopyStatus('failed');
    }
  }

  return <Stack component="section" spacing={1} aria-label={`Encrypted key: ${role}`}>
    <Typography component="h3" variant="subtitle2">{role}</Typography>
    <Box component="pre" sx={{ m: 0, p: 1, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', bgcolor: 'action.hover' }}>
      {encryptedText}
    </Box>
    <Stack direction="row" spacing={1} alignItems="center">
      <Button size="small" onClick={() => void copy()}>Copy {role} key</Button>
      {copyStatus !== 'idle' && <Typography role="status" variant="caption">
        {copyStatus === 'copied' ? 'Copied.' : 'Clipboard unavailable. Select and copy the text manually.'}
      </Typography>}
    </Stack>
  </Stack>;
}

/**
 * Displays the immediate key handover and the optional durable issuance result.
 *
 * The caller supplies only the encrypted text from the current authenticated
 * submission, kept in memory and scoped to this request. This component does
 * not fetch or retain it. On a later visit, pass only the issued credential ID.
 *
 * @param props - Immediate exports and public certificate information, when available.
 * @returns Key text and the public certificate link, or nothing if neither exists.
 */
export function GeneratedCsrResult({ keyExports = [], credentialId, publicRepositoryBase }: ResultProps) {
  if (!keyExports.length && !credentialId) return null;
  return <Stack spacing={2}>
    {keyExports.length > 0 && <Paper component="section" aria-label="Applicant keys" variant="outlined" sx={{ p: 2 }}>
      <Stack spacing={2}>
        <Alert severity="info">Copy and save the encrypted keys before closing this page.</Alert>
        {keyExports.map(entry => <KeyExport key={entry.role} {...entry} />)}
      </Stack>
    </Paper>}
    {credentialId && <Paper component="section" aria-label="Issued certificate" variant="outlined" sx={{ p: 2 }}>
      <Stack spacing={1}>
        <Typography sx={{ overflowWrap: 'anywhere' }}>Certificate ID: {credentialId}</Typography>
        {publicRepositoryBase && <Link href={`${publicRepositoryBase}/certificates/${encodeURIComponent(credentialId)}`}>
          Open public certificate
        </Link>}
      </Stack>
    </Paper>}
  </Stack>;
}
