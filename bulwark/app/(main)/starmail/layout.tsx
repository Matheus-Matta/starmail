import type { Metadata } from 'next';
import { ThemeProvider } from '@/components/providers/theme-provider';

export const metadata: Metadata = {
  title: 'StarMail console',
  robots: { index: false, follow: false },
};

/**
 * The StarMail console (/starmail): tenant administration over the StarMail
 * control plane. It sits outside the localized tree and the webmail admin
 * dashboard: its operators sign in to the control plane, not to Bulwark.
 */
export default function StarmailLayout({ children }: { children: React.ReactNode }) {
  return <ThemeProvider>{children}</ThemeProvider>;
}
