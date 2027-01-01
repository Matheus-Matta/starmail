// The name the UI uses when it speaks about the app itself ("Open links in
// StarMail"). A branded deployment (APP_NAME) uses its own name; a stock
// install has the default "Webmail", so it says StarMail. (#1160)
export function productName(appName: string | undefined | null): string {
  const name = appName?.trim();
  return name && name !== 'Webmail' ? name : 'StarMail';
}
