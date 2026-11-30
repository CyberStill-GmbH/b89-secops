import { createHmac, timingSafeEqual } from 'node:crypto';
import { Body, Controller, HttpCode, HttpException, Inject, Post, Req } from '@nestjs/common';
import type { IncomingRequest } from '../http/http-contracts.js';
import {
  NIGHT_CONTAINMENT_RULE_ID,
  type CloudflareNightContainmentService,
  type NightContainmentDispatch,
} from '../runtime/cloudflare-night-containment.js';

export const CLOUDFLARE_NIGHT_CONTAINMENT = Symbol('CLOUDFLARE_NIGHT_CONTAINMENT');
const MAX_BODY_BYTES = 16 * 1024;
const MAX_CLOCK_SKEW_SECONDS = 300;
const ALLOWED_KEYS = [
  'alertRef', 'executionKey', 'ruleId', 'sourceIp', 'eventTimestamp', 'zoneRef', 'pathRef',
  'ruleRef', 'evidenceCount', 'evidenceWindowSeconds', 'attackClass',
] as const;
// Rule 101517 only represents the 15-in-120-second sensitive-path scan detector.
// Injection/exploit categories require separate, independently validated rules.
const ATTACK_CLASSES = new Set(['sensitive_path_scan']);

export interface CloudflareNightDispatchRuntime {
  readonly service?: CloudflareNightContainmentService;
  readonly blockedStatus?: string;
  readonly dispatchSecret: string;
  readonly now: () => Date;
}

function header(request: IncomingRequest, name: string): string | undefined {
  const value = request.headers[name];
  return typeof value === 'string' ? value : undefined;
}

function parseBody(value: unknown): NightContainmentDispatch | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const input = value as Record<string, unknown>;
  const keys = Object.keys(input);
  if (keys.length !== ALLOWED_KEYS.length || keys.some((key) => !ALLOWED_KEYS.includes(key as (typeof ALLOWED_KEYS)[number]))) return undefined;
  const textFields = ['alertRef', 'executionKey', 'sourceIp', 'eventTimestamp', 'zoneRef', 'pathRef', 'ruleRef'] as const;
  if (textFields.some((key) => typeof input[key] !== 'string' || (input[key] as string).length < 1 || (input[key] as string).length > 256 || (input[key] as string).trim() !== input[key])) return undefined;
  if (input.ruleId !== NIGHT_CONTAINMENT_RULE_ID || !Number.isSafeInteger(input.evidenceCount) ||
      (input.evidenceCount as number) < 15 || input.evidenceWindowSeconds !== 120 ||
      typeof input.attackClass !== 'string' || !ATTACK_CLASSES.has(input.attackClass)) return undefined;
  const timestamp = input.eventTimestamp as string;
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/u.test(timestamp) || !Number.isFinite(Date.parse(timestamp))) return undefined;
  if (!/^[A-Za-z0-9._:-]{1,128}$/u.test(input.alertRef as string) || !/^[A-Za-z0-9._:-]{1,128}$/u.test(input.executionKey as string)) return undefined;
  for (const key of ['zoneRef', 'pathRef', 'ruleRef'] as const) {
    if (!/^[A-Za-z0-9._:/-]{1,256}$/u.test(input[key] as string)) return undefined;
  }
  return {
    alertRef: input.alertRef as string,
    executionKey: input.executionKey as string,
    ruleId: NIGHT_CONTAINMENT_RULE_ID,
    sourceIp: input.sourceIp as string,
    eventTimestamp: timestamp,
    zoneRef: input.zoneRef as string,
    pathRef: input.pathRef as string,
    ruleRef: input.ruleRef as string,
    evidenceCount: input.evidenceCount as number,
    evidenceWindowSeconds: 120,
    attackClass: input.attackClass as NightContainmentDispatch['attackClass'],
  };
}

function canonicalBody(input: NightContainmentDispatch): string {
  return JSON.stringify({
    alertRef: input.alertRef,
    executionKey: input.executionKey,
    ruleId: input.ruleId,
    sourceIp: input.sourceIp,
    eventTimestamp: input.eventTimestamp,
    zoneRef: input.zoneRef,
    pathRef: input.pathRef,
    ruleRef: input.ruleRef,
    evidenceCount: input.evidenceCount,
    evidenceWindowSeconds: input.evidenceWindowSeconds,
    attackClass: input.attackClass,
  });
}

@Controller('api/soar/cloudflare/night-containment')
export class CloudflareNightContainmentController {
  public constructor(@Inject(CLOUDFLARE_NIGHT_CONTAINMENT) private readonly runtime: CloudflareNightDispatchRuntime) {}

  @Post('dispatch')
  @HttpCode(202)
  public async dispatch(@Req() request: IncomingRequest, @Body() body: unknown) {
    if (!this.runtime.dispatchSecret) throw new HttpException('Not found', 404);
    const payload = parseBody(body);
    if (!payload || Buffer.byteLength(canonicalBody(payload), 'utf8') > MAX_BODY_BYTES) throw new HttpException('Invalid request', 400);
    const contentLength = header(request, 'content-length');
    if (contentLength && /^\d+$/u.test(contentLength) && Number(contentLength) > MAX_BODY_BYTES) throw new HttpException('Payload too large', 413);
    const timestamp = header(request, 'x-b89-timestamp');
    const signature = header(request, 'x-b89-signature');
    if (!timestamp || !/^\d{10}$/u.test(timestamp) || !signature || !/^sha256=[a-f0-9]{64}$/u.test(signature)) throw new HttpException('Unauthorized', 401);
    const nowSeconds = Math.floor(this.runtime.now().getTime() / 1000);
    const sentAt = Number(timestamp);
    if (Math.abs(nowSeconds - sentAt) > MAX_CLOCK_SKEW_SECONDS) throw new HttpException('Unauthorized', 401);
    const expected = createHmac('sha256', this.runtime.dispatchSecret)
      .update(`cloudflare-night-containment-v1.${timestamp}.${canonicalBody(payload)}`, 'utf8').digest();
    const supplied = Buffer.from(signature.slice('sha256='.length), 'hex');
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) throw new HttpException('Unauthorized', 401);
    if (!this.runtime.service) return { accepted: true, status: this.runtime.blockedStatus ?? 'blocked_configuration_unavailable' };
    try {
      return { accepted: true, ...await this.runtime.service.dispatch(payload) };
    } catch {
      // Do not leak provider or database errors; the signed caller can safely retry the same executionKey.
      throw new HttpException('Unavailable', 503);
    }
  }
}
