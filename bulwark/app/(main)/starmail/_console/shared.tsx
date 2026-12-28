'use client';

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { useTimeoutWhileMounted } from '@/hooks/use-timeout-while-mounted';
import { cn } from '@/lib/cn';
import { ConsoleApiError } from '@/lib/starmail/client';
import { pickLocale, translator, type ConsoleLocale, type MessageKey, type Translate } from '@/lib/starmail/messages';

/* ------------------------------------------------------------------ text */

const TextContext = createContext<{ t: Translate; locale: ConsoleLocale }>({ t: translator('en'), locale: 'en' });

export function TextProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocale] = useState<ConsoleLocale>('en');
  useEffect(() => {
    // The browser's own languages; the console has no locale in its URL.
    setLocale(pickLocale(navigator.languages?.length ? navigator.languages : [navigator.language]));
  }, []);
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);
  const value = useMemo(() => ({ t: translator(locale), locale }), [locale]);
  return <TextContext.Provider value={value}>{children}</TextContext.Provider>;
}

export const useText = () => useContext(TextContext);

export function useDateFormat() {
  const { locale } = useText();
  return useCallback(
    (value: string | null | undefined) => {
      if (!value) return '—';
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return '—';
      return new Intl.DateTimeFormat(locale === 'pt' ? 'pt-BR' : 'en', { dateStyle: 'medium', timeStyle: 'short' }).format(date);
    },
    [locale],
  );
}

/** A readable sentence for a failed call. */
export function describeError(t: Translate, error: unknown): string {
  if (!(error instanceof ConsoleApiError)) return t('error.generic', { message: error instanceof Error ? error.message : String(error) });
  if (error.status === 403) return t('error.forbidden');
  if (error.code === 'version_mismatch' || error.status === 412) return t('error.version_mismatch');
  if (error.code === 'quota_exceeded') return t('error.quota_exceeded', { limit: String(error.details?.limit ?? '') });
  if (error.status === 409) return t('error.conflict', { message: error.message });
  return t('error.generic', { message: error.message });
}

/* ------------------------------------------------------------------ notices */

interface Notice {
  id: number;
  /** info fades; error and secret (a one-time password) stay until dismissed. */
  tone: 'info' | 'error' | 'secret';
  text: string;
}

const NoticeContext = createContext<(tone: Notice['tone'], text: string) => void>(() => {});

export function NoticeProvider({ children }: { children: React.ReactNode }) {
  const [notices, setNotices] = useState<Notice[]>([]);
  const next = useRef(0);
  const later = useTimeoutWhileMounted();
  const push = useCallback((tone: Notice['tone'], text: string) => {
    const id = ++next.current;
    setNotices((list) => [...list.slice(-3), { id, tone, text }]);
    // Errors and one-time secrets stay until dismissed; plain confirmations fade.
    if (tone === 'info') later(() => setNotices((list) => list.filter((notice) => notice.id !== id)), 6000);
  }, [later]);
  const { t } = useText();
  return (
    <NoticeContext.Provider value={push}>
      {children}
      <div className="fixed bottom-4 right-4 z-50 flex max-w-md flex-col gap-2" role="status" aria-live="polite">
        {notices.map((notice) => (
          <div
            key={notice.id}
            className={cn(
              'flex items-start gap-3 rounded-md border px-4 py-3 text-sm shadow-lg',
              notice.tone === 'error'
                ? 'border-destructive bg-background text-destructive'
                : notice.tone === 'secret'
                  ? 'border-warning bg-card text-card-foreground'
                  : 'border-border bg-card text-card-foreground',
            )}
          >
            <span className={cn('flex-1 break-words select-text', notice.tone === 'secret' && 'font-mono')}>{notice.text}</span>
            <button
              type="button"
              className="text-muted-foreground hover:text-foreground"
              onClick={() => setNotices((list) => list.filter((entry) => entry.id !== notice.id))}
              aria-label={t('common.close')}
            >
              ×
            </button>
          </div>
        ))}
      </div>
    </NoticeContext.Provider>
  );
}

export const useNotice = () => useContext(NoticeContext);

/**
 * Runs a console action with a busy flag and error reporting. Resolves to
 * the action's value, or undefined when it failed (the error is shown).
 */
export function useAction() {
  const notice = useNotice();
  const { t } = useText();
  const [busy, setBusy] = useState(false);
  const run = useCallback(
    async <T,>(action: () => Promise<T>, onError?: (error: unknown) => void): Promise<T | undefined> => {
      setBusy(true);
      try {
        return await action();
      } catch (error) {
        notice('error', describeError(t, error));
        onError?.(error);
        return undefined;
      } finally {
        setBusy(false);
      }
    },
    [notice, t],
  );
  return { busy, run };
}

/* ------------------------------------------------------------------ pieces */

const STATUS_TONE: Record<string, string> = {
  active: 'bg-success/15 text-success',
  ready: 'bg-success/15 text-success',
  succeeded: 'bg-success/15 text-success',
  completed: 'bg-success/15 text-success',
  verified: 'bg-info/15 text-info',
  provisioning: 'bg-info/15 text-info',
  pending: 'bg-info/15 text-info',
  running: 'bg-info/15 text-info',
  queued: 'bg-info/15 text-info',
  pending_verification: 'bg-warning/15 text-warning',
  suspended: 'bg-warning/15 text-warning',
  disabled: 'bg-warning/15 text-warning',
  deleting: 'bg-muted text-muted-foreground',
  deleted: 'bg-muted text-muted-foreground',
  cancelled: 'bg-muted text-muted-foreground',
  delivered: 'bg-success/15 text-success',
  revoked: 'bg-muted text-muted-foreground',
  released: 'bg-muted text-muted-foreground',
  expired: 'bg-warning/15 text-warning',
  failed: 'bg-destructive/15 text-destructive',
  firing: 'bg-destructive/15 text-destructive',
  resolved: 'bg-muted text-muted-foreground',
};

export function StatusBadge({ status }: { status: string }) {
  const { t } = useText();
  const key = `status.${status}` as MessageKey;
  const label = t(key) === key ? status : t(key);
  return (
    <span className={cn('inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap', STATUS_TONE[status] ?? 'bg-muted text-muted-foreground')}>
      {label}
    </span>
  );
}

/** Statuses that change on their own as the worker runs. */
export const TRANSITIONAL = new Set(['provisioning', 'deleting', 'pending_verification', 'verified', 'pending', 'running', 'queued']);

export function Section({ title, actions, children }: { title: string; actions?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-border bg-card text-card-foreground">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
        <h2 className="text-base font-semibold">{title}</h2>
        {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
      </header>
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Table({ head, children, empty, isEmpty }: { head: React.ReactNode[]; children: React.ReactNode; empty: string; isEmpty: boolean }) {
  if (isEmpty) return <p className="text-sm text-muted-foreground">{empty}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-muted-foreground">
          <tr>
            {head.map((cell, index) => (
              <th key={index} scope="col" className="px-2 py-2 font-medium">
                {cell}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-border">{children}</tbody>
      </table>
    </div>
  );
}

export function Cell({ children, className }: { children: React.ReactNode; className?: string }) {
  return <td className={cn('px-2 py-2 align-middle', className)}>{children}</td>;
}

export function Field({ label, help, children, id }: { label: string; help?: string; children: React.ReactNode; id: string }) {
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      {children}
      {help ? <p className="text-xs text-muted-foreground">{help}</p> : null}
    </div>
  );
}

export function SelectInput(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...props}
      className={cn(
        'h-10 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground focus-visible:border-ring focus-visible:outline-hidden',
        props.className,
      )}
    />
  );
}

/**
 * A modal built on the native <dialog>: the browser traps focus, closes on
 * Escape and restores focus to the opener. The console avoids the webmail's
 * dialogs, which read the upstream catalog.
 */
export function Modal({
  open,
  title,
  onClose,
  children,
  footer,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal?.();
    if (!open && dialog.open) dialog.close?.();
  }, [open]);
  return (
    <dialog
      ref={ref}
      onClose={onClose}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      className="m-auto w-[min(32rem,calc(100vw-2rem))] rounded-lg border border-border bg-background p-0 text-foreground shadow-xl backdrop:bg-black/50"
      aria-labelledby="starmail-modal-title"
    >
      {open ? (
        <div className="flex flex-col gap-4 p-5">
          <h2 id="starmail-modal-title" className="text-lg font-semibold">
            {title}
          </h2>
          {children}
          {footer ? <div className="flex justify-end gap-2">{footer}</div> : null}
        </div>
      ) : null}
    </dialog>
  );
}

/** A yes/no question; `requireText` makes the operator type a value first (destructive actions). */
export function ConfirmModal({
  open,
  title,
  message,
  confirmLabel,
  destructive,
  requireText,
  requireLabel,
  busy,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel: string;
  destructive?: boolean;
  requireText?: string;
  requireLabel?: string;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const { t } = useText();
  const [typed, setTyped] = useState('');
  useEffect(() => {
    if (!open) setTyped('');
  }, [open]);
  const blocked = requireText !== undefined && typed !== requireText;
  return (
    <Modal
      open={open}
      title={title}
      onClose={onClose}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant={destructive ? 'destructive' : 'default'} disabled={blocked || busy} onClick={onConfirm}>
            {busy ? t('common.working') : confirmLabel}
          </Button>
        </>
      }
    >
      <p className="text-sm">{message}</p>
      {requireText !== undefined ? (
        <Field id="starmail-confirm-text" label={requireLabel ?? ''}>
          <input
            id="starmail-confirm-text"
            className="h-10 rounded-md border border-input bg-background px-3 text-sm"
            value={typed}
            onChange={(event) => setTyped(event.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
      ) : null}
    </Modal>
  );
}

/** A value with a copy button; it also stays selectable by hand. */
export function CopyValue({ value }: { value: string }) {
  const { t } = useText();
  const [copied, setCopied] = useState(false);
  const later = useTimeoutWhileMounted();
  return (
    <div className="flex items-center gap-2">
      <code className="flex-1 break-all rounded bg-muted px-2 py-1 text-xs select-all">{value}</code>
      <Button
        variant="ghost"
        size="xs"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            setCopied(true);
            later(() => setCopied(false), 2000);
          } catch {
            /* The value stays selectable by hand. */
          }
        }}
      >
        {copied ? t('domains.copied') : t('domains.copy')}
      </Button>
    </div>
  );
}

/** Re-runs `load` every few seconds while `active`, and when the tab regains focus. */
export function usePolling(load: () => void, active: boolean, intervalMs = 5000) {
  const latest = useRef(load);
  useEffect(() => {
    latest.current = load;
  });
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') latest.current();
    }, intervalMs);
    return () => clearInterval(timer);
  }, [active, intervalMs]);
}
