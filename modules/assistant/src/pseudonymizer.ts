import { randomBytes } from 'node:crypto';
import { isIP } from 'node:net';

import { isCredentialField, scrubCredentials } from './credential-redaction.js';

const EMAIL = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}/gu;
const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/gu;
const IPV6_CANDIDATE = /(?<![\w:])[a-f\d:]{0,39}:[a-f\d:.]{1,45}(?:%[\w.-]{1,32})?(?![\w:])/giu;
const MAC = /\b(?:[\da-f]{2}[:-]){5}[\da-f]{2}\b/giu;
const URL_VALUE = /\bhttps?:\/\/[^\s"'<>]+/giu;
const HOME_PATH =
  /((?:\b[a-z]:\\(?:users|documents and settings)\\|\/(?:home|Users)\/))([^\\/\s"'<>]+)/giu;
const ACCOUNT =
  /\b(?:user|usuario|host|hostname|computer|device|upn|account|principal|identity):[^\s,"'<>{}\]]{1,256}/giu;
const MARKER = /<(?:usuario|ip)_\d+>|\[(?:usuario|ip|activo|url|identidad)_\d+_[a-f0-9]{12}\]/gu;
const IS_MARKER =
  /^(?:<(?:usuario|ip)_\d+>|\[(?:usuario|ip|activo|url|identidad)_\d+_[a-f0-9]{12}\])$/u;
const PERSON_FIELD =
  /^(?:user|username|userid|userprincipalname|upn|displayname|firstname|lastname|fullname|principal|principalid|subjectid|actorid|closedby|account|accountname|email|mail|ownername)$/u;
const HOST_FIELD =
  /^(?:host|hostname|computer|computername|devicename|deviceid|endpointname|agentname)$/u;
const OPAQUE_FIELD =
  /^(?:phone|phonenumber|mobilephone|passport|dni|streetaddress|postaladdress|filename)$/u;
type Kind = 'usuario' | 'ip' | 'activo' | 'url' | 'identidad';

/** One private mapping for a turn. The governed mode is mandatory at the provider boundary. */
export class Pseudonymizer {
  private readonly forward = new Map<string, string>();
  private readonly reverse = new Map<string, string>();
  private readonly counters: Record<Kind, number> = {
    usuario: 0,
    ip: 0,
    activo: 0,
    url: 0,
    identidad: 0,
  };
  private readonly scope = randomBytes(6).toString('hex');

  public constructor(
    private readonly enabled = true,
    public readonly governed = false,
  ) {}

  private token(kind: Kind, value: string): string {
    if (IS_MARKER.test(value)) return value;
    // Las identidades son insensibles a mayúsculas en el directorio; conservar la primera forma
    // vista para la restitución, pero reutilizar su marcador en menciones posteriores.
    const key = kind + ':' + (kind === 'usuario' ? value.toLocaleLowerCase('en-US') : value);
    const known = this.forward.get(key);
    if (known) return known;
    this.counters[kind] += 1;
    const stem = kind + '_' + this.counters[kind];
    const marker = this.governed ? '[' + stem + '_' + this.scope + ']' : '<' + stem + '>';
    this.forward.set(key, marker);
    this.reverse.set(marker, value);
    return marker;
  }

  public mask(text: string): string {
    if (!this.enabled && !this.governed) return text;
    let result = text;
    if (this.governed) {
      result = scrubCredentials(result)
        .replace(URL_VALUE, (match) => this.token('url', match))
        .replace(
          HOME_PATH,
          (_match, prefix: string, user: string) => prefix + this.token('usuario', user),
        )
        .replace(MAC, (match) => this.token('activo', match))
        .replace(IPV6_CANDIDATE, (match) =>
          isIP(match.split('%')[0]!) === 6 ? this.token('ip', match) : match,
        )
        .replace(ACCOUNT, (match) => this.token('identidad', match));
    }
    return result
      .replace(EMAIL, (match) => this.token('usuario', match))
      .replace(IPV4, (match) => this.token('ip', match));
  }

  public maskJson(value: unknown, field = ''): unknown {
    if (!this.enabled && !this.governed) return value;
    const name = field.toLowerCase().replace(/[-_.\s]/gu, '');
    if (this.governed && isCredentialField(field)) return '[REDACTED]';
    if (typeof value === 'string') {
      if (this.governed && value.length > 0) {
        // Redact first: a credential inside an identity field must not enter the reversible map.
        const clean = scrubCredentials(value);
        if (PERSON_FIELD.test(name)) return this.token('usuario', clean);
        if (HOST_FIELD.test(name)) return this.token('activo', clean);
        if (OPAQUE_FIELD.test(name)) return this.token('identidad', clean);
      }
      return this.mask(value);
    }
    if (Array.isArray(value)) return value.map((item) => this.maskJson(item, field));
    if (value && typeof value === 'object') {
      return Object.fromEntries(
        Object.entries(value).map(([key, item]) => [this.mask(key), this.maskJson(item, key)]),
      );
    }
    return value;
  }

  /** For authorized internal tool lookups. Governed responses never pass through this method. */
  public unmask(text: string): string {
    return this.reverse.size === 0
      ? text
      : text.replace(MARKER, (marker) => this.reverse.get(marker) ?? marker);
  }

  public unmaskJson(value: unknown): unknown {
    if (typeof value === 'string') return this.unmask(value);
    if (Array.isArray(value)) return value.map((item) => this.unmaskJson(item));
    if (value && typeof value === 'object') {
      return Object.fromEntries(
        Object.entries(value).map(([key, item]) => [this.unmask(key), this.unmaskJson(item)]),
      );
    }
    return value;
  }
}
