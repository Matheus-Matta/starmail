'use client';

import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, request, type Identity } from '@/lib/starmail/client';
import { COLOR_PATTERN, type Branding, type Tenant } from '@/lib/starmail/types';
import { Field, Section, useAction, useNotice, useText } from './shared';

/** Only https logos are shown; the control plane enforces the same rule. */
function safeLogo(url: string | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).protocol === 'https:' ? url : null;
  } catch {
    return null;
  }
}

function safeColor(color: string | undefined): string | null {
  return color && COLOR_PATTERN.test(color) ? color : null;
}

/** The tenant's logo and colour, next to its name in the header. */
export function BrandMark({ branding, name }: { branding: Branding; name: string }) {
  // A logo that fails to load is hidden rather than shown as alt text.
  const [failed, setFailed] = useState<string | null>(null);
  const candidate = safeLogo(branding.logoUrl);
  const logo = candidate && candidate !== failed ? candidate : null;
  const color = safeColor(branding.primaryColor);
  if (!logo && !color) return null;
  return (
    <span className="flex items-center gap-2">
      {color ? <span aria-hidden className="h-6 w-1.5 rounded-full" style={{ backgroundColor: color }} /> : null}
      {logo ? (
        // A plain img: the URL is tenant-supplied, and next/image would need every host allow-listed.
        <img
          src={logo}
          alt={name}
          referrerPolicy="no-referrer"
          onError={() => setFailed(logo)}
          className="h-8 max-w-[8rem] overflow-hidden object-contain"
        />
      ) : null}
    </span>
  );
}

export function BrandingSection({
  identity,
  tenant,
  version,
  onSaved,
}: {
  identity: Identity;
  tenant: Tenant;
  version: number;
  onSaved: () => Promise<void>;
}) {
  const { t } = useText();
  const notice = useNotice();
  const editable = can(identity, tenant.id, 'manage_branding');
  const [draft, setDraft] = useState(() => ({
    primaryColor: tenant.branding?.primaryColor ?? '',
    logoUrl: tenant.branding?.logoUrl ?? '',
    supportEmail: tenant.branding?.supportEmail ?? '',
  }));
  const { busy, run } = useAction();
  const update = (patch: Partial<typeof draft>) => setDraft((current) => ({ ...current, ...patch }));
  const colorValid = draft.primaryColor === '' || COLOR_PATTERN.test(draft.primaryColor);

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    const body: Branding = {};
    if (draft.primaryColor.trim()) body.primaryColor = draft.primaryColor.trim();
    if (draft.logoUrl.trim()) body.logoUrl = draft.logoUrl.trim();
    if (draft.supportEmail.trim()) body.supportEmail = draft.supportEmail.trim();
    const result = await run(
      () => request<Tenant>('PUT', `/tenants/${tenant.id}/branding`, { body, version }),
      () => void onSaved(),
    );
    if (result) {
      notice('info', t('branding.saved'));
      await onSaved();
    }
  };

  const current = tenant.branding ?? {};
  if (!editable) {
    const empty = !current.primaryColor && !current.logoUrl && !current.supportEmail;
    return (
      <Section title={t('branding.title')}>
        {empty ? (
          <p className="text-sm text-muted-foreground">{t('branding.none')}</p>
        ) : (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
            <dt className="text-muted-foreground">{t('branding.preview')}</dt>
            <dd><BrandMark branding={current} name={tenant.displayName} /></dd>
            {current.supportEmail ? (
              <>
                <dt className="text-muted-foreground">{t('branding.supportEmail')}</dt>
                <dd className="break-all">{current.supportEmail}</dd>
              </>
            ) : null}
          </dl>
        )}
      </Section>
    );
  }

  return (
    <Section title={t('branding.title')}>
      <form onSubmit={save} className="flex flex-col gap-3">
        <Field id="branding-color" label={t('branding.primaryColor')} help={t('branding.primaryColorHelp')}>
          <div className="flex items-center gap-2">
            <input
              type="color"
              aria-label={t('branding.pickColor')}
              value={COLOR_PATTERN.test(draft.primaryColor) ? draft.primaryColor : '#000000'}
              onChange={(event) => update({ primaryColor: event.target.value })}
              className="h-9 w-12 cursor-pointer rounded border border-input bg-background"
            />
            <Input
              id="branding-color"
              value={draft.primaryColor}
              onChange={(event) => update({ primaryColor: event.target.value })}
              placeholder="#0a7cff"
              pattern="#[0-9a-fA-F]{6}"
              maxLength={7}
              spellCheck={false}
              aria-invalid={!colorValid}
            />
          </div>
        </Field>
        <Field id="branding-logo" label={t('branding.logoUrl')} help={t('branding.logoUrlHelp')}>
          <Input
            id="branding-logo"
            type="url"
            value={draft.logoUrl}
            onChange={(event) => update({ logoUrl: event.target.value })}
            placeholder="https://"
            pattern="https://.+"
            maxLength={2048}
            spellCheck={false}
          />
        </Field>
        <Field id="branding-support" label={t('branding.supportEmail')} help={t('branding.supportEmailHelp')}>
          <Input
            id="branding-support"
            type="email"
            value={draft.supportEmail}
            onChange={(event) => update({ supportEmail: event.target.value })}
            maxLength={254}
            spellCheck={false}
          />
        </Field>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <BrandMark branding={{ primaryColor: draft.primaryColor, logoUrl: draft.logoUrl }} name={tenant.displayName} />
          <Button type="submit" size="sm" disabled={busy || !colorValid}>
            {busy ? t('common.working') : t('branding.save')}
          </Button>
        </div>
      </form>
    </Section>
  );
}
