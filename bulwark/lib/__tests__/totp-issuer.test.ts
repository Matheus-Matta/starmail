import { describe, expect, it } from 'vitest';
import { totpIssuer } from '../totp-issuer';

describe('totpIssuer', () => {
  it('uses the configured app name', () => {
    expect(totpIssuer('Acme Mail')).toBe('Acme Mail');
  });

  it('keeps Stalwart on a stock install', () => {
    expect(totpIssuer('Webmail')).toBe('StarMail');
    expect(totpIssuer('')).toBe('StarMail');
    expect(totpIssuer('  ')).toBe('StarMail');
    expect(totpIssuer(undefined)).toBe('StarMail');
  });
});
