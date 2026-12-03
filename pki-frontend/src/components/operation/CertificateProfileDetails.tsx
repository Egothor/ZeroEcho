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

import { Alert, Box, Stack, Typography } from '@mui/material';
import { decodeProfileDocument } from '@/api/certificateProfileDocument';
import { profileFields, type ProfileField, type ProfileObject } from '@/api/certificateProfileSchema';
import { displayLabel } from '@/api/labels';

type Entry = readonly [key: string, value: unknown];

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function entries(value: Record<string, unknown>, fields: readonly ProfileField[]): Entry[] {
  const keys = new Set([...fields.map(field => field.key), ...Object.keys(value)]);
  return Array.from(keys).filter(key => Object.hasOwn(value, key)).map(key => [key, value[key]]);
}

function structured(value: unknown): boolean {
  return record(value) || (Array.isArray(value) && value.some(record));
}

function fieldLabel(key: string, field?: ProfileField): string {
  return field?.label ?? displayLabel(key);
}

function scalar(value: unknown): string {
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (value === null || value === undefined || value === '') return '—';
  return String(value);
}

function Facts({ facts, fields }: { readonly facts: readonly Entry[]; readonly fields: readonly ProfileField[] }) {
  if (!facts.length) return null;
  return <Box component="dl" sx={{ m: 0, display: 'grid', gridTemplateColumns: 'minmax(0, 2fr) minmax(0, 3fr)', columnGap: 1.5, rowGap: 0.5 }}>
    {facts.map(([key, value]) => (
      <Box key={key} component="div" sx={{ display: 'contents' }}>
        <Typography component="dt" variant="body2" color="text.secondary">{fieldLabel(key, fields.find(field => field.key === key))}</Typography>
        <Typography component="dd" variant="body2" sx={{ m: 0, overflowWrap: 'anywhere' }}>
          {Array.isArray(value) ? value.map(scalar).join(', ') || 'None' : scalar(value)}
        </Typography>
      </Box>
    ))}
  </Box>;
}

function Details({ value, fields = [] }: { readonly value: Record<string, unknown>; readonly fields?: readonly ProfileField[] }) {
  const items = entries(value, fields);
  return <Stack spacing={1.5}>
    <Facts facts={items.filter(([, value]) => !structured(value))} fields={fields} />
    {items.filter(([, value]) => structured(value)).map(([key, value]) => {
      const field = fields.find(field => field.key === key);
      return <Box component="section" key={key} aria-label={fieldLabel(key, field)}>
        <Typography component="h5" variant="subtitle2" sx={{ mb: 0.5 }}>{fieldLabel(key, field)}</Typography>
        <StructuredValue value={value} field={field} />
      </Box>;
    })}
  </Stack>;
}

function StructuredValue({ value, field }: { readonly value: unknown; readonly field?: ProfileField }) {
  if (record(value)) return <Details value={value} fields={field?.fields?.(value as ProfileObject)} />;
  if (!Array.isArray(value)) return null;
  return <Box component="ol" sx={{ m: 0, pl: 2.5, '& > li + li': { mt: 1 } }}>
    {value.map((item, index) => <li key={index}>
      {record(item) ? <Details value={item} fields={field?.item?.fields?.(item as ProfileObject)} /> : scalar(item)}
    </li>)}
  </Box>;
}

function inspectDocument(encoded: unknown): ProfileObject | undefined {
  if (typeof encoded !== 'string') return undefined;
  try {
    return decodeProfileDocument(encoded);
  } catch {
    return undefined;
  }
}

/**
 * Presents an inspected certificate profile as the stored values and ordered rules.
 * @param props - Successful profile.inspect result, including canonical document and metadata.
 * @returns A compact read-only detail view with a metadata fallback for older responses.
 */
export function CertificateProfileDetails({ result }: { readonly result: Readonly<Record<string, unknown>> }) {
  const { document: encoded, ...metadata } = result;
  const document = inspectDocument(encoded);
  if (!document) {
    return <Stack spacing={1.5}>
      <Alert severity="warning">{encoded === undefined ? 'This server did not include the certificate profile document.' : 'The certificate profile document could not be read.'}</Alert>
      <Details value={metadata} />
    </Stack>;
  }

  const fields = profileFields(document);
  const items = entries(document, fields);
  const storedMetadata = Object.fromEntries(Object.entries(metadata).filter(([key]) =>
    !Object.hasOwn(document, key) && !['maximumValidity', 'publicKeyAlgorithms', 'x509BindingPolicies'].includes(key)));
  return <Stack component="section" aria-label="Certificate profile details" spacing={2} sx={{ minWidth: 0 }}>
    <Box>
      <Typography component="h3" variant="h4" sx={{ overflowWrap: 'anywhere' }}>{String(document.displayName || document.profileId || 'Certificate profile')}</Typography>
      <Typography variant="caption" color="text.secondary">Version {scalar(document.profileVersion)} · {scalar(document.profileId)}</Typography>
    </Box>
    <Facts facts={items.filter(([key, value]) => !structured(value) && !['displayName', 'profileId', 'profileVersion'].includes(key))} fields={fields} />
    <Box sx={{ display: 'grid', gridTemplateColumns: { xs: 'minmax(0, 1fr)', md: 'repeat(2, minmax(0, 1fr))' }, gap: 1.5, alignItems: 'start' }}>
      {items.filter(([, value]) => structured(value)).map(([key, value]) => {
        const field = fields.find(field => field.key === key);
        return <Box key={key} component="section" aria-label={fieldLabel(key, field)}
          sx={{ minWidth: 0, border: 1, borderColor: 'divider', borderRadius: 1, p: 1.5 }}>
          <Typography component="h4" variant="subtitle2" sx={{ mb: 0.75 }}>{fieldLabel(key, field)}</Typography>
          <StructuredValue value={value} field={field} />
        </Box>;
      })}
    </Box>
    {Object.keys(storedMetadata).length > 0 && <Box component="section" aria-label="Stored version metadata">
      <Typography component="h4" variant="subtitle2" sx={{ mb: 0.5 }}>Stored version metadata</Typography>
      <Details value={storedMetadata} />
    </Box>}
  </Stack>;
}
