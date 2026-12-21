import type { AssistantTool } from '@b89/assistant';

interface Skill {
  id: string;
  version: string;
  title: string;
  levels: readonly string[];
  tools: readonly string[];
  source: string;
  steps: readonly string[];
}

const skills: readonly Skill[] = [
  {
    id: 'correlacion-de-eventos',
    version: '1.0',
    title: 'Correlación de eventos',
    levels: ['Lectura', 'Higiene', 'L1', 'L2', 'L3'],
    tools: ['get_alert_context'],
    source: 'https://github.com/OTRF/OSSEM',
    steps: [
      'Fija la ventana UTC y registra fuente, sujeto, acción, objeto y referencia de cada observación.',
      'Relaciona identificadores estables entre fuentes. Separa una coincidencia temporal de una relación confirmada.',
      'Contrasta la hipótesis con una explicación benigna y cita los eventos que permiten distinguirlas. Registra los intervalos sin cobertura.',
    ],
  },
  {
    id: 'correo-sospechoso',
    version: '1.0',
    title: 'Alcance de correo sospechoso',
    levels: ['L2', 'L3'],
    tools: ['search_events', 'get_alert_context'],
    source:
      'https://github.com/demisto/content/blob/master/Packs/Phishing/Playbooks/Phishing_-_Generic_v3_6_8_README.md',
    steps: [
      'Reúne los resultados de autenticación de correo disponibles, remitente, destinatarios e identificador del mensaje.',
      'Correlaciona mensajes afines y actividad posterior de la misma cuenta. Distingue recepción, interacción y acceso confirmado.',
      'Informa del alcance observado, de las fuentes ausentes y de los identificadores que justifican el escalamiento.',
    ],
  },
  {
    id: 'alcance-del-incidente',
    version: '1.0',
    title: 'Reconstrucción del incidente',
    levels: ['L3'],
    tools: ['get_incident_timeline', 'get_incident_alerts'],
    source: 'https://github.com/OTRF/OSSEM',
    steps: [
      'Ordena alertas y eventos por hora de ocurrencia y conserva la hora de ingesta cuando difiera.',
      'Construye la secuencia por cuenta, activo y recurso. Verifica cada transición con una referencia independiente cuando esté disponible.',
      'Distingue activos afectados, relacionados y pendientes de verificar. Reporta al responsable los cambios materiales de alcance o impacto.',
    ],
  },
];

export function analystSkillGuidance(priority: string): string {
  const level = priority === 'P1' ? 'L3' : priority === 'P2' ? 'L2' : 'L1';
  return skills
    .filter((skill) => skill.levels.includes(level))
    .map(
      (skill) =>
        `${skill.title} (v${skill.version}), si corresponde a la evidencia disponible: ${skill.steps.join(' ')}`,
    )
    .join('\n');
}

export function agentSkillTools(
  level: string,
  available: readonly AssistantTool[],
): AssistantTool[] {
  const names = new Set(available.map((tool) => tool.name));
  const allowed = skills.filter(
    (skill) => skill.levels.includes(level) && skill.tools.every((name) => names.has(name)),
  );
  return [
    {
      name: 'list_investigation_skills',
      label: 'Consultar skills',
      readOnly: true,
      description: 'Procedimientos del gateway disponibles para esta sesión y sus herramientas.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      async run() {
        return {
          ok: true,
          data: allowed.map(({ id, title, version }) => ({ id, title, version })),
        };
      },
    },
    {
      name: 'get_investigation_skill',
      label: 'Consultar procedimiento',
      readOnly: true,
      description: 'Obtiene pasos, versión, herramientas y procedencia de una skill autorizada.',
      inputSchema: {
        type: 'object',
        properties: { id: { type: 'string' } },
        required: ['id'],
        additionalProperties: false,
      },
      async run(input) {
        const skill = allowed.find((candidate) => candidate.id === input['id']);
        return skill
          ? { ok: true, data: skill }
          : { ok: false, error: 'Skill no disponible para esta sesión.' };
      },
    },
  ];
}
