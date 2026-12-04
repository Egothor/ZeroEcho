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

import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useInfiniteQuery, useMutation, useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Alert, Box, Button, Checkbox, Dialog, DialogContent, DialogTitle, FormControlLabel, MenuItem, Stack, TextField, Typography } from '@mui/material';
import { newAdministrativeRequestId } from '@/api/administrativeRequests';
import { ApiRequestError } from '@/api/client';
import { generatedCsrPath, listGeneratedCsrProfiles, listGeneratedCsrTargets, readGeneratedCsrSelection, submitGeneratedCsr,
  type GeneratedCsrParameter, type GeneratedCsrSelection } from '@/api/generatedCsr';
import { useGeneratedCsrExports } from '@/components/generatedCsrExportsContext';

type TargetList = Awaited<ReturnType<typeof listGeneratedCsrTargets>>;
type ParameterValue = string | number | boolean;
type KeyChoice = { readonly algorithm: string; readonly signature: string; readonly parameters: Readonly<Record<string, ParameterValue>> };
type San = { readonly type: string; readonly value: string };

function parameterValue(field: GeneratedCsrParameter, raw: string): ParameterValue {
  return field.type === 'integer' && raw !== '' ? Number(raw) : raw;
}

function ParameterField({ field, value, disabled, update }: {
  readonly field: GeneratedCsrParameter;
  readonly value: ParameterValue | undefined;
  readonly disabled: boolean;
  readonly update: (value: ParameterValue) => void;
}) {
  const label = field.label ?? field.name;
  if (field.type === 'boolean') return <FormControlLabel label={label}
    control={<Checkbox checked={value === true} onChange={(event) => update(event.target.checked)} disabled={disabled} />} />;
  if (field.type === 'select') return (
    <TextField select label={label} value={value ?? ''} required={field.required !== false} disabled={disabled}
      onChange={(event) => update(event.target.value)} fullWidth>
      {(field.choices ?? []).map(choice => <MenuItem key={choice} value={choice}>{choice}</MenuItem>)}
    </TextField>
  );
  return <TextField label={label} type={field.type === 'integer' ? 'number' : 'text'} value={value ?? ''}
    required={field.required !== false} fullWidth disabled={disabled}
    onChange={(event) => update(parameterValue(field, event.target.value))}
    slotProps={{ htmlInput: { min: field.minimum, max: field.maximum, step: field.step } }} />;
}

function KeyFields({ roles, choices, update, disabled }: {
  readonly roles: GeneratedCsrSelection['roles'];
  readonly choices: Readonly<Record<string, KeyChoice>>;
  readonly update: (role: string, value: KeyChoice) => void;
  readonly disabled: boolean;
}) {
  return roles.map(({ role, algorithms }) => {
    const current = choices[role];
    const selected = algorithms.find(option => option.algorithm === current?.algorithm);
    return <Stack component="fieldset" key={role} spacing={2} sx={{ border: '1px solid', borderColor: 'divider', borderRadius: 1, p: 2, minWidth: 0 }}>
      <Typography component="legend">{role} key</Typography>
      <TextField select fullWidth label={`Algorithm for ${role}`} value={current?.algorithm ?? ''} required disabled={disabled}
        onChange={(event) => {
          const algorithm = algorithms.find(option => option.algorithm === event.target.value);
          if (!algorithm) return;
          const parameters = Object.fromEntries(algorithm.parameters.flatMap(field =>
            field.defaultValue === undefined && field.type !== 'boolean' ? [] : [[field.name, field.defaultValue ?? false]]));
          update(role, { algorithm: algorithm.algorithm,
            signature: algorithm.signatures.length === 1 ? algorithm.signatures[0]?.id ?? '' : '', parameters });
        }}>
        {algorithms.map(option => <MenuItem key={option.algorithm} value={option.algorithm}>{option.displayName ?? option.algorithm}</MenuItem>)}
      </TextField>
      {current && selected && <TextField select fullWidth label={`Signature for ${role}`} value={current.signature}
        required disabled={disabled || selected.signatures.length === 1}
        onChange={event => update(role, { ...current, signature: event.target.value })}>
        {selected.signatures.map(signature => <MenuItem key={signature.id} value={signature.id}>{signature.displayName ?? signature.id}</MenuItem>)}
      </TextField>}
      {current && selected?.parameters.map(field => <ParameterField key={field.name} field={field} disabled={disabled}
        value={current.parameters[field.name]} update={value => update(role, { ...current, parameters: { ...current.parameters, [field.name]: value } })} />)}
    </Stack>;
  });
}

const sanHelp: Readonly<Record<string, string>> = {
  DNS_NAME: 'Enter the server hostname, for example server.example.com.',
  RFC822_NAME: 'Enter an email address, for example user@example.com.',
};

function SanFields({ types, minimum, maximum, sans, update, disabled }: {
  readonly types: GeneratedCsrSelection['sanTypes'];
  readonly minimum: number;
  readonly maximum: number;
  readonly sans: readonly San[];
  readonly update: (value: readonly San[]) => void;
  readonly disabled: boolean;
}) {
  if (!types.length) return null;
  return <Stack spacing={2}>
    <Typography variant="subtitle2">Subject alternative names</Typography>
    {minimum > 0 && <Typography variant="body2">This profile requires {minimum === 1
      ? 'at least one subject alternative name.' : `at least ${minimum} subject alternative names.`}</Typography>}
    {sans.map((san, index) => <Stack key={index} direction={{ xs: 'column', sm: 'row' }} spacing={1}>
      <TextField select label={`Name type ${index + 1}`} value={san.type} fullWidth disabled={disabled}
        onChange={event => update(sans.map((item, position) => position === index ? { ...item, type: event.target.value } : item))}>
        {types.map(type => <MenuItem key={type.type} value={type.type}>{type.displayName ?? type.type}</MenuItem>)}
      </TextField>
      <TextField label={`Name ${index + 1}`} fullWidth required value={san.value} disabled={disabled}
        helperText={sanHelp[san.type]}
        onChange={event => update(sans.map((item, position) => position === index ? { ...item, value: event.target.value } : item))} />
      <Button disabled={disabled} onClick={() => update(sans.filter((_, position) => position !== index))} aria-label={`Remove name ${index + 1}`}>Remove</Button>
    </Stack>)}
    <Button size="small" sx={{ alignSelf: 'start' }} disabled={disabled || sans.length >= maximum} onClick={() => {
      const first = types[0];
      if (first) update([...sans, { type: first.type, value: '' }]);
    }}>Add name</Button>
  </Stack>;
}

function SubmissionForm({ authorityId, profileId, selection, busyChanged }: {
  readonly authorityId: string;
  readonly profileId: string;
  readonly selection: GeneratedCsrSelection;
  readonly busyChanged: (value: boolean) => void;
}) {
  const navigate = useNavigate();
  const exports = useGeneratedCsrExports();
  const [requestId] = useState(newAdministrativeRequestId);
  const [choices, setChoices] = useState<Readonly<Record<string, KeyChoice>>>({});
  const [sans, setSans] = useState<readonly San[]>([]);
  const minimumSans = selection.minimumSans ?? 0;
  const maximumSans = selection.maximumSans ?? 64;
  const sansIncomplete = sans.length < minimumSans || sans.length > maximumSans || sans.some(san => !san.value.trim());
  const [attempted, setAttempted] = useState(false);
  const [failure, setFailure] = useState<{ message: string; checkStatus: boolean }>();
  const inFlight = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => {
    inFlight.current?.abort();
    inFlight.current = undefined;
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (attempted || inFlight.current || !exports || sansIncomplete) return;
    const keys = selection.roles.flatMap(({ role }) => {
      const choice = choices[role];
      return choice?.signature ? [{ role, algorithm: choice.algorithm, signature: choice.signature,
        parameters: Object.fromEntries(Object.entries(choice.parameters).filter(([, value]) => value !== '')) }] : [];
    });
    if (keys.length !== selection.roles.length) return;
    const data = new FormData(event.currentTarget);
    const passphrase = String(data.get('passphrase') ?? '');
    const passphraseControl = event.currentTarget.elements.namedItem('passphrase');
    if (passphraseControl instanceof HTMLInputElement) passphraseControl.value = '';
    if (Array.from(passphrase).length < 16 || /^\d+$/.test(passphrase)) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setAttempted(true);
    busyChanged(true);
    try {
      const result = await submitGeneratedCsr({ version: 1, requestId, authorityId, profileId,
        policyCommitment: selection.policyCommitment, subject: String(data.get('subject') ?? ''), sans, keys, passphrase }, controller.signal);
      if (controller.signal.aborted) return;
      exports.keepExport(result);
      void navigate(generatedCsrPath(requestId));
    } catch (error) {
      if (!controller.signal.aborted) {
        const apiError = error instanceof ApiRequestError ? error : undefined;
        const code = apiError?.code;
        if (code === 'GENERATED_CSR_POLICY_CHANGED') {
          setFailure({ message: 'The selected policy changed. Reopen this form to review the current choices.', checkStatus: false });
        } else if (code === 'GENERATED_CSR_HYBRID_PROOF_UNAVAILABLE') {
          setFailure({ message: 'The server cannot create the required hybrid proofs for this profile.', checkStatus: false });
        } else if (code === 'GENERATED_CSR_PROFILE_REJECTED') {
          setFailure({ message: 'The selected CA or certificate profile rejected this CSR. Check the subject, alternative names and key choices.', checkStatus: false });
        } else if (code === 'GENERATED_CSR_SUBJECT_INVALID') {
          setFailure({ message: 'Enter the subject as an X.500 distinguished name, for example CN=server.example.com.', checkStatus: false });
        } else if (code === 'GENERATED_CSR_SAN_INVALID') {
          setFailure({ message: 'Check that each subject alternative name is valid for its selected type.', checkStatus: false });
        } else if (code === 'GENERATED_CSR_PASSPHRASE_INVALID') {
          setFailure({ message: 'Use an export passphrase of at least 16 characters and at most 1024 UTF-8 bytes that contains a non-digit.', checkStatus: false });
        } else if (code === 'GENERATED_CSR_ALREADY_ATTEMPTED') {
          setFailure({ message: 'The server has already recorded a generation attempt for this ID.', checkStatus: true });
        } else if (code === 'GENERATED_CSR_PROVIDER_UNAVAILABLE') {
          setFailure({ message: 'The server could not complete generation (GENERATED_CSR_PROVIDER_UNAVAILABLE).', checkStatus: true });
        } else if (apiError && apiError.status >= 400 && apiError.status < 500) {
          const reason = /^GENERATED_CSR_[A-Z_]+$/.test(apiError.code) ? ` (${apiError.code})` : '';
          setFailure({ message: `The server rejected the submission${reason}. Reopen the form to submit a new request.`, checkStatus: false });
        } else {
          setFailure({ message: 'The submission result could not be confirmed.', checkStatus: true });
        }
      }
    } finally {
      if (!controller.signal.aborted) {
        inFlight.current = undefined;
        busyChanged(false);
      }
    }
  }

  return <Box component="form" onSubmit={(event) => void submit(event)}><Stack spacing={2}>
    <TextField name="subject" label="Subject distinguished name" fullWidth disabled={attempted}
      helperText="Use attribute=value format, for example CN=server.example.com. Separate multiple attributes with commas." />
    <SanFields types={selection.sanTypes} minimum={minimumSans} maximum={maximumSans}
      sans={sans} update={setSans} disabled={attempted} />
    <KeyFields roles={selection.roles} choices={choices} disabled={attempted}
      update={(role, value) => setChoices(previous => ({ ...previous, [role]: value }))} />
    <TextField name="passphrase" type="password" autoComplete="new-password" label="Export passphrase" required fullWidth disabled={attempted}
      helperText="At least 16 characters, with at least one non-digit."
      slotProps={{ htmlInput: { minLength: 16, pattern: '.*[^0-9].*' } }} />
    {failure && <Alert severity="warning" action={failure.checkStatus
      ? <Button onClick={() => void navigate(generatedCsrPath(requestId))}>Check request status</Button> : undefined}>
      {failure.message} Request ID: {requestId}
    </Alert>}
    <Button type="submit" variant="contained" disabled={attempted || !exports || sansIncomplete || selection.roles.some(({ role }) => !choices[role]?.signature)}>Create and submit</Button>
  </Stack></Box>;
}

function GeneratedCsrDialog({ authorities, moreAuthorities, loadingAuthorities, authorityPageFailed, close }: {
  readonly authorities: TargetList['authorities'];
  readonly moreAuthorities?: () => void;
  readonly loadingAuthorities: boolean;
  readonly authorityPageFailed: boolean;
  readonly close: () => void;
}) {
  const [authorityId, setAuthorityId] = useState('');
  const [profileId, setProfileId] = useState('');
  const [busy, setBusy] = useState(false);
  const [profilePages, setProfilePages] = useState<ReadonlyMap<string, Awaited<ReturnType<typeof listGeneratedCsrProfiles>>>>(new Map());
  const authority = authorities.find(target => target.authorityId === authorityId);
  const extraProfiles = profilePages.get(authorityId);
  const profiles = [...new Map([...(authority?.profiles ?? []), ...(extraProfiles?.profiles ?? [])].map(profile => [profile.profileId, profile])).values()];
  const nextProfileId = extraProfiles ? extraProfiles.nextProfileId : authority?.nextProfileId;
  const profilePage = useMutation({ mutationFn: ({ id, cursor }: { id: string; cursor: string }) => listGeneratedCsrProfiles(id, cursor),
    retry: false, onSuccess: (value, { id }) => setProfilePages(previous => {
      const pages = new Map(previous);
      pages.set(id, { ...value, profiles: [...(previous.get(id)?.profiles ?? []), ...value.profiles] });
      return pages;
    }) });
  const selection = useQuery({ queryKey: ['generatedCsr', 'selection', authorityId, profileId], enabled: Boolean(authorityId && profileId),
    queryFn: ({ signal }) => readGeneratedCsrSelection(authorityId, profileId, signal), retry: false, refetchOnMount: 'always',
    refetchOnWindowFocus: false, refetchOnReconnect: false });
  return <Dialog open onClose={busy ? undefined : close} maxWidth="sm" fullWidth>
    <DialogTitle>Create CSR</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      <TextField select fullWidth label="Receiving authority" value={authorityId} disabled={busy}
        onChange={event => { setAuthorityId(event.target.value); setProfileId(''); }}>
        {authorities.map(authority => <MenuItem key={authority.authorityId} value={authority.authorityId}>
          {authority.displayName ?? authority.authorityId}
        </MenuItem>)}
      </TextField>
      {moreAuthorities && <Button size="small" sx={{ alignSelf: 'start' }} disabled={busy || loadingAuthorities}
        onClick={moreAuthorities}>Load more authorities</Button>}
      {authorityPageFailed && <Alert severity="warning">More receiving authorities could not be loaded.</Alert>}
      <TextField select fullWidth label="Certificate profile" value={profileId} disabled={busy || !authorityId}
        onChange={event => setProfileId(event.target.value)}>
        {profiles.map(profile => <MenuItem key={profile.profileId} value={profile.profileId}>{profile.displayName ?? profile.profileId}</MenuItem>)}
      </TextField>
      {nextProfileId && <Button size="small" sx={{ alignSelf: 'start' }} disabled={busy || profilePage.isPending}
        onClick={() => profilePage.mutate({ id: authorityId, cursor: nextProfileId })}>Load more profiles</Button>}
      {profilePage.isError && profilePage.variables?.id === authorityId && <Alert severity="warning">More certificate profiles could not be loaded.</Alert>}
      {selection.isLoading && <Typography role="status">Reading key choices…</Typography>}
      {selection.isError && <Alert severity="error">Key choices are unavailable for this authority and profile.</Alert>}
      {selection.data?.available === false && <Alert severity="info">The server cannot generate a CSR for this profile.</Alert>}
      {selection.data && selection.data.available !== false && <SubmissionForm key={`${authorityId}:${profileId}:${selection.data.policyCommitment}`} authorityId={authorityId}
        profileId={profileId} selection={selection.data} busyChanged={setBusy} />}
      <Button disabled={busy} onClick={close}>Close</Button>
    </Stack></DialogContent>
  </Dialog>;
}

/**
 * Reveals CSR generation only when the authenticated server returns eligible targets.
 * @returns The generated CSR action and its scoped submission dialog, when enabled.
 */
export function GeneratedCsrAction() {
  const exports = useGeneratedCsrExports();
  const [open, setOpen] = useState(false);
  const targets = useInfiniteQuery({ queryKey: ['generatedCsr', 'targets'], enabled: exports !== undefined,
    queryFn: ({ signal, pageParam }) => listGeneratedCsrTargets(signal, pageParam), initialPageParam: undefined as string | undefined,
    getNextPageParam: page => page.nextAuthorityId, retry: false });
  const authorities = [...new Map((targets.data?.pages ?? []).flatMap(page =>
    page.authorities.map(authority => [authority.authorityId, authority] as const))).values()];
  if (!exports || (!targets.hasNextPage && !authorities.some(authority => authority.profiles.length || authority.nextProfileId))) return null;
  return <Box sx={{ mb: 2 }}>
    <Button variant="contained" onClick={() => setOpen(true)}>Create CSR</Button>
    {open && <GeneratedCsrDialog authorities={authorities} close={() => setOpen(false)}
      moreAuthorities={targets.hasNextPage ? () => { void targets.fetchNextPage(); } : undefined}
      loadingAuthorities={targets.isFetchingNextPage} authorityPageFailed={targets.isFetchNextPageError} />}
  </Box>;
}
