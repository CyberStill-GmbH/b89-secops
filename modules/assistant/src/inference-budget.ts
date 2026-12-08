import { InferenceNotSentError } from './investigations/ports.js';
import { estimateMicroUsd, worstCaseMicroUsd, type RateCard } from './investigations/rate-card.js';
import type { InferenceTier } from './investigations/types.js';
import type { AssistantModel } from './ports.js';

export interface BudgetLimits {
  day: number; perCase: number; actorCalls: number; sourceCalls: number; concurrency: number;
}
export interface InferenceScope {
  tenant:string; caseKey:string; actor:string; source:'chat'|'worker'; attempt:string;
  route:string; tier:InferenceTier;
}
export type QueryRows = <T>(sql:string, ...values:unknown[])=>Promise<T[]>;
export class GatewayDenied extends InferenceNotSentError {}
export interface GatewaySummary {
  revision:number; stopped:boolean; estimated:number; billed:number|null;
  reserved:number; uncertain:number; settled:number; p50:number|null; p95:number|null;
  guards: {code:string; hits:number}[];
}
export class InferenceBudget {
  public constructor(private readonly query:QueryRows, private readonly limits:BudgetLimits,
    private readonly card:RateCard,
    private readonly locked:<T>(tenant:string,fn:(stopped:boolean)=>Promise<T>)=>Promise<T>) {}

  public withEffectFence<T>(tenant:string, fn:(stopped:boolean)=>Promise<T>):Promise<T> {
    return this.locked(tenant,fn);
  }

  public model(inner:AssistantModel,scope:InferenceScope):AssistantModel {
    let round=0;
    return {complete:async(request,signal,onDelta)=>{
      if (signal?.aborted) throw new InferenceNotSentError();
      // Byte upper bound plus protocol framing. Input, tools and history are included.
      const bytes=Buffer.byteLength(JSON.stringify(request))+4096;
      const worst=worstCaseMicroUsd(bytes,request.maxTokens,scope.tier,this.card);
      const key=scope.source==='worker' ? scope.attempt : scope.attempt+'.'+(++round);
      const [{reason}={}]=await this.query<{reason:string}>(
        'SELECT ai_gateway_admit($1,$2,$3,$4,$5,$6,$7,$8::bigint,$9::bigint,$10::bigint,$11::int,$12::int,$13::int) AS reason',
        scope.tenant,key,scope.caseKey,scope.actor,scope.source,scope.route,this.card.version,
        worst,this.limits.day,this.limits.perCase,this.limits.actorCalls,this.limits.sourceCalls,this.limits.concurrency);
      if (reason!=='OK') throw new GatewayDenied(reason ?? 'GATEWAY_UNAVAILABLE');
      const finish=async(state:string,cost:number|null,usage:unknown,transient:boolean)=>{
        const [r]=await this.query<{ok:boolean}>('SELECT ai_gateway_finish($1,$2,$3,$4::bigint,$5::jsonb,$6) AS ok',
          scope.tenant,key,state,cost,usage===null?null:JSON.stringify(usage),transient);
        if (!r?.ok) throw Error('GATEWAY_SETTLEMENT_UNCONFIRMED');
      };
      let response;
      try {
        if (signal?.aborted) throw new InferenceNotSentError('CANCELLED');
        response=await inner.complete(request,signal,onDelta);
      } catch(error) {
        const released=error instanceof InferenceNotSentError;
        // Only transport or explicit transient provider errors contribute to the breaker.
        await finish(released?'released':'unknown',null,null,
          released ? error.code==='PROVIDER_TRANSIENT' : !signal?.aborted && !(error instanceof Error && error.message==='PROVIDER_REJECTED'));
        throw error;
      }
      const usage={inputTokens:response.usage?.inputTokens,outputTokens:response.usage?.outputTokens,
        cacheReadTokens:response.usage?.cacheReadTokens??0,cacheWriteTokens:response.usage?.cacheWriteTokens??0};
      if (!Object.values(usage).every(n=>Number.isSafeInteger(n) && n>=0)) {
        await finish('unknown',null,null,false);
        throw Error('GATEWAY_USAGE_UNKNOWN');
      }
      await finish('settled',estimateMicroUsd(usage,scope.tier,this.card),usage,false);
      return response;
    }};
  }

  public async stop(tenant:string,expectedRevision:number,actor:string) {
    const [row]=await this.query<{ok:boolean}>('SELECT ai_gateway_stop($1,$2::int,$3) AS ok',tenant,expectedRevision,actor);
    return row?.ok===true;
  }
  public async reconcile(tenant:string,attempt:string,billed:number,actor:string,evidenceRef:string) {
    const [row]=await this.query<{ok:boolean}>('SELECT ai_gateway_reconcile($1,$2,$3::bigint,$4,$5) AS ok',tenant,attempt,billed,actor,evidenceRef);
    return row?.ok===true;
  }
  public async summary(tenant:string):Promise<GatewaySummary> {
    const [row]=await this.query<{summary:GatewaySummary}>('SELECT ai_gateway_summary($1) AS summary',tenant);
    if (!row?.summary) throw Error('GATEWAY_UNAVAILABLE');
    return row.summary;
  }
}
