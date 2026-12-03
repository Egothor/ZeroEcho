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

import { Box, Button, Checkbox, FormControlLabel, MenuItem, Stack, TextField, Typography } from '@mui/material';
import {
  changeProfileField, initialProfileFieldValue, profileFields,
  type ProfileField, type ProfileObject, type ProfileValue,
} from '@/api/certificateProfileSchema';

interface FieldProps {
  readonly field: ProfileField;
  readonly value: ProfileValue | undefined;
  readonly disabled?: boolean;
  readonly onChange: (value: ProfileValue | undefined) => void;
}

function isObject(value: ProfileValue | undefined): value is ProfileObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function Fields({ fields, value, disabled, onChange }: {
  readonly fields: (value: ProfileObject) => readonly ProfileField[];
  readonly value: ProfileObject;
  readonly disabled?: boolean;
  readonly onChange: (value: ProfileObject) => void;
}) {
  return <Stack spacing={2}>
    {fields(value).map(field => <Field key={field.key} field={field} value={value[field.key] ?? (!field.optional ? field.defaultValue : undefined)} disabled={disabled}
      onChange={next => onChange(changeProfileField(value, field, next, fields))} />)}
  </Stack>;
}

function Field(props: FieldProps) {
  const { field, value, onChange, disabled } = props;
  if (!field.optional) return <FieldInput {...props} />;
  return <Stack spacing={1}>
    <FormControlLabel label={`Include ${field.label.toLowerCase()}`} control={
      <Checkbox checked={value !== undefined} disabled={disabled || field.readOnly}
        onChange={(_, checked) => onChange(checked ? initialProfileFieldValue(field) : undefined)} />
    } />
    {value !== undefined && <FieldInput {...props} />}
  </Stack>;
}

function FieldInput({ field, value, disabled, onChange }: FieldProps) {
  if (field.kind === 'boolean') return <FormControlLabel label={field.label} control={
    <Checkbox checked={value === true} disabled={disabled || field.readOnly} onChange={(_, checked) => onChange(checked)} />
  } />;

  if (field.kind === 'object') {
    const object = isObject(value) ? value : {};
    return <Box component="fieldset" sx={{ m: 0, p: 2, minWidth: 0, border: 1, borderColor: 'divider', borderRadius: 1 }}>
      <Typography component="legend" variant="subtitle2">{field.label}</Typography>
      {field.fields && <Fields fields={field.fields} value={object} disabled={disabled} onChange={onChange} />}
    </Box>;
  }

  if (field.kind === 'list') {
    const list = Array.isArray(value) ? value : [];
    const item = field.item;
    if (!item) return null;
    const move = (from: number, to: number) => {
      const reordered = [...list];
      [reordered[from], reordered[to]] = [reordered[to]!, reordered[from]!];
      onChange(reordered);
    };
    return <Box component="fieldset" sx={{ m: 0, p: 2, minWidth: 0, border: 1, borderColor: 'divider', borderRadius: 1 }}>
      <Typography component="legend" variant="subtitle2">{field.label}</Typography>
      <Stack spacing={2} alignItems="stretch">
        {list.map((entry, index) => <Stack key={index} spacing={1} alignItems="stretch">
          <FieldInput field={{ ...item, label: `${item.label} ${index + 1}` }} value={entry} disabled={disabled}
            onChange={next => onChange(list.map((previous, position) => position === index ? next ?? previous : previous))} />
          <Stack direction="row" spacing={1}>
            {item.kind === 'object' && list.length > 1 && <>
              <Button type="button" size="small" disabled={disabled || index === 0}
                aria-label={`Move ${item.label.toLowerCase()} ${index + 1} up`} onClick={() => move(index, index - 1)}>Move up</Button>
              <Button type="button" size="small" disabled={disabled || index === list.length - 1}
                aria-label={`Move ${item.label.toLowerCase()} ${index + 1} down`} onClick={() => move(index, index + 1)}>Move down</Button>
            </>}
            <Button type="button" size="small" aria-label={`Remove ${item.label.toLowerCase()} ${index + 1}`} disabled={disabled}
              onClick={() => onChange(list.filter((_, position) => position !== index))}>Remove</Button>
          </Stack>
        </Stack>)}
        <Button type="button" size="small" sx={{ alignSelf: 'flex-start' }} disabled={disabled || list.length >= 128}
          onClick={() => onChange([...list, initialProfileFieldValue(item)])}>Add {item.label.toLowerCase()}</Button>
      </Stack>
    </Box>;
  }

  const scalar = typeof value === 'string' || typeof value === 'number' ? value : '';
  return <TextField fullWidth size="small" label={field.label} value={scalar} required
    disabled={disabled || (field.kind === 'select' && field.readOnly)} slotProps={{ input: { readOnly: field.readOnly }, htmlInput: field.kind === 'number' ? { step: 1 } : undefined }}
    select={field.kind === 'select'} type={field.kind === 'number' ? 'number' : 'text'}
    onChange={event => {
      const next = event.target.value;
      onChange(field.kind === 'number' && next !== '' ? Number(next) : next);
    }}>
    {field.kind === 'select' && [...new Set([...(field.choices ?? []), ...(typeof scalar === 'string' && scalar ? [scalar] : [])])]
      .map(choice => <MenuItem key={choice} value={choice}>{choice}</MenuItem>)}
  </TextField>;
}

/**
 * Renders certificate policy controls.
 * @param props - Draft, edit context and callback. Editing locks the stored profile identifier.
 * @returns Labelled controls for the applicable fields of the certificate policy.
 */
export function CertificateProfileFields({ value, editing, disabled, onChange }: {
  readonly value: ProfileObject;
  readonly editing: boolean;
  readonly disabled?: boolean;
  readonly onChange: (value: ProfileObject) => void;
}) {
  const fields = (document: ProfileObject) => profileFields(document)
    .map(field => editing && ['profileId', 'certificateType'].includes(field.key) ? { ...field, readOnly: true } : field);
  return <Fields fields={fields} value={value} disabled={disabled} onChange={onChange} />;
}
