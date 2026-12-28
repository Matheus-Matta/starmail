import { NextResponse } from 'next/server';
import { logger } from '@/lib/logger';
import { ConsoleConfigError, readConsoleConfig, type ConsoleConfig } from '@/lib/starmail/config';

export const NO_STORE = { 'Cache-Control': 'no-store' } as const;

/** A console error in the control plane's own shape, so the page reads one format. */
export function consoleError(status: number, code: string, message: string): NextResponse {
  return NextResponse.json({ error: { code, message } }, { status, headers: NO_STORE });
}

/** The configuration, or the response to send when the console is off or misconfigured. */
export function loadConsoleConfig(): { config: ConsoleConfig } | { response: NextResponse } {
  try {
    const config = readConsoleConfig();
    if (!config) {
      return { response: consoleError(404, 'console_disabled', 'The StarMail console is not configured on this server.') };
    }
    return { config };
  } catch (error) {
    // The message names the variable, never its value.
    logger.error('StarMail console configuration is invalid', {
      error: error instanceof ConsoleConfigError ? error.message : 'unknown',
    });
    return { response: consoleError(503, 'console_misconfigured', 'The StarMail console is misconfigured; see the server log.') };
  }
}
