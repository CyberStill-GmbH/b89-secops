import type { AssistantTool, ToolInput } from '@b89/assistant';

// El catálogo se revisa explícitamente cuando cambia la superficie de investigación.
const READS = new Set(['get_rule_mitre', 'lookup_runbook', 'whoami', 'get_alert_context',
  'find_alerts', 'get_incident', 'get_incident_alerts', 'get_incident_timeline',
  'entity_activity', 'get_entity_risk', 'sources_health']);
const KNOWLEDGE = new Set(['get_rule_mitre', 'lookup_runbook', 'whoami']);

function validArguments(tool: AssistantTool, input: ToolInput): boolean {
  const properties = (tool.inputSchema.properties ?? {}) as Record<string, {type?: string; enum?: readonly unknown[]}>;
  const required = (tool.inputSchema.required ?? []) as readonly string[];
  return required.every(key => Object.hasOwn(input, key)) &&
    Object.entries(input).every(([key,value]) => {
      if (!Object.hasOwn(properties,key)) return false;
      const field = properties[key]!;
      const validType = field.type === 'integer' ? Number.isSafeInteger(value) : typeof value === field.type;
      return validType && (typeof value !== 'string' || value.length <= 512) &&
        (!field.enum || field.enum.includes(value));
    });
}

export function governedTools(tools: readonly AssistantTool[], knowledgeOnly = false): AssistantTool[] {
  const allowed = knowledgeOnly ? KNOWLEDGE : READS;
  return tools.filter(tool => tool.readOnly !== false && allowed.has(tool.name)).map(tool => ({
    ...tool, readOnly: true,
    async run(input, signal) {
      if (!validArguments(tool,input)) return {ok:false, error:'Argumentos fuera del contrato.'};
      const outcome = await tool.run(input, signal);
      if (!outcome.ok) return {ok:false, error:'Lectura no disponible.'};
      if ((JSON.stringify(outcome.data)?.length ?? 0) > 24_000) {
        return {ok:false, error:'Lectura demasiado extensa.'};
      }
      return outcome;
    },
  }));
}
