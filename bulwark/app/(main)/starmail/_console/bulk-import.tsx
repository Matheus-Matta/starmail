'use client';

import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { ConsoleApiError, request } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import type { ImportResult, ImportRowError, Tenant } from '@/lib/starmail/types';
import { Cell, describeError, Field, Modal, Table, useAction, useNotice, useText } from './shared';

const MAX_FILE_BYTES = 2 * 1024 * 1024;

type Verdict =
  | { kind: 'ready'; create: number; skipped: number; ignored: string[] }
  | { kind: 'invalid'; count: number; errors: ImportRowError[] };

/**
 * Bulk import from a CSV file: the control plane checks the whole file
 * first (a dry run), and only a file that passes can be imported. The
 * import itself is all or nothing.
 */
export function ImportMailboxes({ open, tenant, onClose, onImported }: { open: boolean; tenant: Tenant; onClose: () => void; onImported: () => void }) {
  const { t } = useText();
  const notice = useNotice();
  const { busy, run } = useAction();
  const [file, setFile] = useState<{ name: string; text: string } | null>(null);
  const [skipExisting, setSkipExisting] = useState(false);
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [key, setKey] = useState(() => crypto.randomUUID());

  useEffect(() => {
    if (open) {
      setFile(null);
      setSkipExisting(false);
      setVerdict(null);
      setKey(crypto.randomUUID());
    }
  }, [open]);

  const path = (dryRun: boolean) =>
    `/tenants/${tenant.id}/mailbox-imports?${new URLSearchParams({
      ...(dryRun ? { dryRun: 'true' } : {}),
      ...(skipExisting ? { onExisting: 'skip' } : {}),
    })}`;

  const choose = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const chosen = event.target.files?.[0];
    setVerdict(null);
    setKey(crypto.randomUUID());
    if (!chosen) {
      setFile(null);
      return;
    }
    if (chosen.size > MAX_FILE_BYTES) {
      notice('error', t('bulk.tooLarge'));
      setFile(null);
      return;
    }
    setFile({ name: chosen.name, text: await chosen.text() });
  };

  // A file with bad rows is an answer, not a failure: it is shown in the
  // dialog, row by row, without an error notice.
  const [checking, setChecking] = useState(false);
  const check = async () => {
    if (!file) return;
    setChecking(true);
    try {
      const result = await request<ImportResult>('POST', path(true), { csv: file.text });
      const ignored = (result.meta?.ignoredColumns ?? []) as string[];
      setVerdict({ kind: 'ready', create: result.data.create?.length ?? 0, skipped: result.data.skipped.length, ignored });
    } catch (error) {
      if (error instanceof ConsoleApiError && error.code === 'import_invalid' && error.details) {
        const errors = (error.details.errors ?? []) as ImportRowError[];
        setVerdict({ kind: 'invalid', count: Number(error.details.errorCount ?? errors.length), errors });
      } else {
        notice('error', describeError(t, error));
      }
    } finally {
      setChecking(false);
    }
  };
  const problem = (error: ImportRowError) => {
    const key = `bulk.code.${error.code}` as MessageKey;
    return t(key) === key ? error.message : t(key);
  };

  const submit = async () => {
    if (!file || verdict?.kind !== 'ready') return;
    const result = await run(() => request<ImportResult>('POST', path(false), { csv: file.text, idempotencyKey: key }));
    if (result) {
      notice('info', t('bulk.done', { created: result.data.created?.length ?? 0, skipped: result.data.skipped.length }));
      onImported();
    }
  };

  return (
    <Modal open={open} title={t('bulk.importTitle')} onClose={onClose}>
      <div className="flex flex-col gap-3" data-bulk-import>
        <p className="text-sm text-muted-foreground">{t('bulk.importHelp')}</p>
        <p className="text-xs text-muted-foreground">{t('bulk.importSso')}</p>
        <Field id="bulk-file" label={t('bulk.file')}>
          <input
            id="bulk-file"
            type="file"
            accept=".csv,text/csv"
            onChange={(event) => void choose(event)}
            className="text-sm file:mr-3 file:rounded-md file:border file:border-border file:bg-muted file:px-3 file:py-1.5 file:text-sm"
          />
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={skipExisting}
            onChange={(event) => {
              setSkipExisting(event.target.checked);
              setVerdict(null);
              setKey(crypto.randomUUID());
            }}
          />
          {t('bulk.skipExisting')}
        </label>
        {verdict?.kind === 'ready' ? (
          <div className="rounded-md border border-success/40 bg-success/10 p-3 text-sm" data-bulk-verdict="ready">
            <p>{t('bulk.ready', { create: verdict.create, skipped: verdict.skipped })}</p>
            {verdict.ignored.length > 0 ? <p className="mt-1 text-xs text-muted-foreground">{t('bulk.ignored', { columns: verdict.ignored.join(', ') })}</p> : null}
          </div>
        ) : null}
        {verdict?.kind === 'invalid' ? (
          <div className="flex flex-col gap-2" data-bulk-verdict="invalid">
            <p className="text-sm text-destructive">{t('bulk.invalid', { count: verdict.count })}</p>
            <div className="max-h-64 overflow-auto">
              <Table head={[t('bulk.row'), t('bulk.field'), t('bulk.problem')]} isEmpty={false} empty="">
                {verdict.errors.map((error) => (
                  <tr key={`${error.row}-${error.field}-${error.code}`} data-bulk-error={error.code}>
                    <Cell className="tabular-nums">{error.row}</Cell>
                    <Cell className="font-mono text-xs">{error.field}</Cell>
                    <Cell className="text-muted-foreground">{problem(error)}</Cell>
                  </tr>
                ))}
              </Table>
            </div>
          </div>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="button" variant="outline" onClick={() => void check()} disabled={busy || checking || !file}>
            {t('bulk.check')}
          </Button>
          <Button type="button" onClick={() => void submit()} disabled={busy || checking || verdict?.kind !== 'ready' || verdict.create === 0}>
            {busy ? t('common.working') : t('bulk.run', { count: verdict?.kind === 'ready' ? verdict.create : 0 })}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
