/** Shared by the governed gateway and both provider adapters. No reversible secret mapping. */
const REDACTED = '[REDACTED]';
const SECRET_FIELD =
  /^(?:authorization|proxyauthorization|cookie|setcookie|password|passwd|pwd|secret|clientsecret|token|accesstoken|refreshtoken|sessiontoken|apikey|xapikey|accesskey|(?:aws)?secretaccesskey|privatekey)$/u;

export function isCredentialField(key: string): boolean {
  return SECRET_FIELD.test(key.toLowerCase().replace(/[-_.\s]/gu, ''));
}

const CREDENTIAL_PATTERNS: readonly (readonly [RegExp, string])[] = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/gu, REDACTED],
  [/([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/giu, `$1${REDACTED}@`],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/giu, `$1 ${REDACTED}`],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/gu, REDACTED],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/gu, REDACTED],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/gu, REDACTED],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/gu, REDACTED],
  [/\bsk-[A-Za-z0-9_-]{16,}/gu, REDACTED],
  [/\b((?:set-)?cookie\s*:\s*)[^\r\n]+/giu, `$1${REDACTED}`],
];
const SECRET_ASSIGNMENT =
  /\b(password|passwd|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|session[_-]?token|(?:x-)?api[_-]?key|(?:aws[_-]?)?secret[_-]?access[_-]?key|access[_-]?key|private[_-]?key|authorization|cookie)(["']?\s*[:=]\s*)("(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s"',;&}]+)/giu;

export function scrubCredentials(text: string): string {
  let output = text;
  for (const [pattern, replacement] of CREDENTIAL_PATTERNS) output = output.replace(pattern, replacement);
  return output.replace(SECRET_ASSIGNMENT, (_match, key: string, separator: string, value: string) => {
    const quote = value[0] === '"' || value[0] === "'" ? value[0] : '';
    return key + separator + quote + REDACTED + quote;
  });
}

export function scrubCredentialsJson(value: unknown): unknown {
  if (typeof value === 'string') return scrubCredentials(value);
  if (Array.isArray(value)) return value.map(scrubCredentialsJson);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        scrubCredentials(key),
        isCredentialField(key) ? REDACTED : scrubCredentialsJson(item),
      ]),
    );
  }
  return value;
}
