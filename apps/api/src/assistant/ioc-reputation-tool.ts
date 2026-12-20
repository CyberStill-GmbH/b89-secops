/**
 * Herramienta MCP `ioc_reputation`: reputación de hash, dominio o URL en VirusTotal (solo lectura).
 * La clave queda en el servidor; quien llama (persona, Analista IA o agente) solo ve el resultado.
 */

import type { AssistantTool, ToolOutcome } from '@b89/assistant';

import {
  IocReputationError,
  type IocKind,
  type IocReputationLookup,
} from '../runtime/virustotal-ioc.js';

const KINDS: readonly IocKind[] = ['file', 'domain', 'url'];

const ERROR_NOTE: Readonly<Record<string, string>> = {
  IOC_INTERNAL:
    'El indicador es interno (dominio privado, nombre sin dominio o IP privada): no se consulta fuera para no filtrarlo.',
  VIRUSTOTAL_RATE_LIMITED:
    'VirusTotal alcanzó el cupo (plan gratuito: 4 por minuto, 500 por día): no hay reputación ahora. No la estimes; reintenta más tarde o sigue sin ella.',
  VIRUSTOTAL_UNAUTHORIZED: 'La clave de VirusTotal del despliegue no es válida: no hay reputación.',
};

export function iocReputationTool(lookup: IocReputationLookup): AssistantTool {
  return {
    name: 'ioc_reputation',
    label: 'Consultando el indicador en VirusTotal',
    description:
      'Reputación externa de UN indicador en VirusTotal: kind=file (hash MD5, SHA-1 o SHA-256), kind=domain o kind=url. ' +
      'Devuelve motores que lo marcan como malicioso o sospechoso, puntaje 0–100, reputación comunitaria, etiquetas y fecha del último análisis. ' +
      'Solo consulta: nunca sube archivos ni envía URLs a analizar. Indicadores internos no se consultan. ' +
      'Para IPs usa ip_reputation. found=false significa que VirusTotal no lo conoce, NO que sea legítimo. ' +
      'Cupo compartido de 4 consultas por minuto: consulta solo los indicadores que deciden el caso.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        kind: { type: 'string', enum: [...KINDS] },
        indicator: {
          type: 'string',
          maxLength: 2048,
          description: 'Hash, dominio o URL completa.',
        },
      },
      required: ['kind', 'indicator'],
    },
    async run(input, signal): Promise<ToolOutcome> {
      const kind = input['kind'];
      const indicator = input['indicator'];
      if (typeof kind !== 'string' || !(KINDS as readonly string[]).includes(kind)) {
        return { ok: false, error: 'El parámetro «kind» debe ser file, domain o url.' };
      }
      if (typeof indicator !== 'string' || indicator.length === 0 || indicator.length > 2048) {
        return { ok: false, error: 'El parámetro «indicator» no es válido.' };
      }
      try {
        const report = await lookup.check(kind as IocKind, indicator, signal);
        return {
          ok: true,
          data: {
            available: true,
            ...report,
            provider: 'VirusTotal',
            verdictHint: !report.found
              ? 'Desconocido para VirusTotal (no prueba legitimidad)'
              : report.malicious >= 3
                ? 'Malicioso conocido (3 o más motores)'
                : report.malicious > 0 || report.suspicious > 0
                  ? 'Sospechoso (pocos motores)'
                  : 'Sin detecciones',
          },
        };
      } catch (error) {
        const code = error instanceof IocReputationError ? error.code : '';
        if (code === 'IOC_INVALID') {
          return { ok: false, error: 'Indicador mal formado para el tipo indicado.' };
        }
        return {
          ok: true,
          data: {
            available: false,
            note:
              ERROR_NOTE[code] ??
              'VirusTotal no respondió: no hay reputación ahora. No la estimes.',
          },
        };
      }
    },
  };
}
