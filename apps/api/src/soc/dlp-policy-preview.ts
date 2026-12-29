/**
 * Revisión de impacto de un borrador de política DLP antes de publicarlo.
 *
 * Funciones puras, sin efectos: comparan el borrador con la revisión publicada y resumen a qué
 * equipos llegaría. La revisión examinada guarda una política por tenant, así que un cambio
 * alcanza a todos los equipos inscritos con credencial vigente.
 */

import type { DlpEndpointRecord } from '../runtime/dlp-policy-store.js';
import {
  DISABLED_DETECTION_DEPTH,
  sameDetectionDepth,
  type DlpDetectionDepth,
} from './dlp-detection-depth.js';

/**
 * Contención en zonas de salida (docs/33): si un archivo con un hallazgo aparece en una memoria USB
 * o en una carpeta sincronizada con la nube (OneDrive, Dropbox, Google Drive, iCloud, Box), el
 * agente lo pone en cuarentena (o solo alerta) en segundos. Apagado por defecto: mueve archivos.
 */
export interface DlpEgressControl {
  readonly enabled: boolean;
  /** `clipboard`: copiar (Ctrl+C) texto con credenciales o archivos con hallazgos (docs/33). */
  readonly zones: readonly ('usb' | 'cloud' | 'clipboard')[];
  readonly action: 'quarantine' | 'alert';
}

export const DISABLED_EGRESS_CONTROL: DlpEgressControl = Object.freeze({
  enabled: false,
  zones: Object.freeze(['cloud', 'usb'] as const),
  action: 'quarantine' as const,
});

export interface DlpPolicyDocument {
  readonly policyVersion: string;
  readonly enabledRuleIds: readonly string[];
  readonly fingerprintsSha256: readonly string[];
  /** Nombre visible de cada documento protegido (SHA-256 → nombre). Ausente en documentos anteriores. */
  readonly fingerprintNames?: Readonly<Record<string, string>>;
  /**
   * Huellas `text-v1:` del mismo texto en PDF y Word. Ausente: el agente conserva su catálogo.
   * `[]` lo vacía. La coincidencia alerta; no pone el archivo en cuarentena.
   */
  readonly fingerprintsTextV1?: readonly string[];
  /** `text-v1:…` → nombre visible. Solo de huellas presentes en `fingerprintsTextV1`. */
  readonly fingerprintTextNames?: Readonly<Record<string, string>>;
  readonly quarantineExactFingerprints: boolean;
  /** Ausente en documentos anteriores: equivale a `DISABLED_EGRESS_CONTROL`. */
  readonly egressControl?: DlpEgressControl;
  /** EDM, shingling y OCR. Ausente = los tres apagados. */
  readonly detectionDepth?: DlpDetectionDepth;
  readonly usbControl: {
    readonly enabled: boolean;
    /**
     * `windows-local`: the built-in «Removable Storage Access» machine policy. Needs no Active
     * Directory, Intune or Defender for Endpoint license and applies to every account on the
     * endpoint. `defender`: Defender Device Control allow-list by Windows SID (legacy, needs MDE).
     */
    readonly engine: 'windows-local' | 'defender';
    /** Only for `windows-local`: block writes (read-only) or block all access. */
    readonly access: 'read-only' | 'block';
    readonly supportedPlanConfirmed: boolean;
    readonly allowedGroups: readonly {
      readonly id: string;
      readonly name: string;
      readonly identities: readonly string[];
    }[];
  };
  /**
   * Cifrado de archivos sensibles al copiarlos a un USB o a `egressRoots` (solo Windows).
   * El modo `all` del agente no está aquí: cifra el trabajo local y se decide al instalar.
   */
  readonly egressProtection: {
    readonly mode: 'off' | 'egress';
    /** Clave pública `age1…`. La privada nunca pasa por B89. */
    readonly recipient: string | null;
    readonly egressRoots: readonly string[];
  };
}

/** Reglas cuyo uso exige aprobación de privacidad (DNI/RUC). */
const PRIVACY_REVIEW_RULE_IDS = new Set([
  'B89_PII_PERU_DNI_CONTEXTUAL',
  'B89_PII_PERU_RUC_CONTEXTUAL',
]);
/** Huellas listadas por sentido; el resto se informa solo como conteo. */
const FINGERPRINT_SAMPLE = 100;

function difference(left: readonly string[], right: readonly string[]): string[] {
  const other = new Set(right);
  return left.filter((item) => !other.has(item)).sort();
}

export type DlpPolicyOperation =
  | 'rules-enabled'
  | 'rules-disabled'
  | 'privacy-rules-enabled'
  | 'fingerprints-added'
  | 'fingerprints-removed'
  | 'text-fingerprints-added'
  | 'text-fingerprints-removed'
  | 'quarantine-enabled'
  | 'quarantine-disabled'
  | 'usb-enabled'
  | 'usb-disabled'
  | 'usb-allowlist-changed'
  | 'usb-engine-changed'
  | 'usb-access-changed'
  | 'usb-plan-confirmation-changed'
  | 'egress-enabled'
  | 'egress-disabled'
  | 'egress-changed'
  | 'encryption-enabled'
  | 'encryption-disabled'
  | 'encryption-key-changed'
  | 'encryption-folders-changed'
  | 'detection-depth-enabled'
  | 'detection-depth-disabled'
  | 'detection-depth-changed'
  | 'policy-version-changed';

export function policyDiff(published: DlpPolicyDocument, draft: DlpPolicyDocument) {
  const rulesEnabled = difference(draft.enabledRuleIds, published.enabledRuleIds);
  const rulesDisabled = difference(published.enabledRuleIds, draft.enabledRuleIds);
  const fingerprintsAdded = difference(draft.fingerprintsSha256, published.fingerprintsSha256);
  const fingerprintsRemoved = difference(published.fingerprintsSha256, draft.fingerprintsSha256);
  const textAdded = difference(draft.fingerprintsTextV1 ?? [], published.fingerprintsTextV1 ?? []);
  const textRemoved = difference(
    published.fingerprintsTextV1 ?? [],
    draft.fingerprintsTextV1 ?? [],
  );

  const before = new Map(published.usbControl.allowedGroups.map((group) => [group.id, group]));
  const after = new Map(draft.usbControl.allowedGroups.map((group) => [group.id, group]));
  const groupSummary = (group: { id: string; name: string; identities: readonly string[] }) => ({
    id: group.id,
    name: group.name,
    identityCount: group.identities.length,
  });
  const groupsAdded = [...after.values()]
    .filter((group) => !before.has(group.id))
    .map(groupSummary);
  const groupsRemoved = [...before.values()]
    .filter((group) => !after.has(group.id))
    .map(groupSummary);
  const groupsChanged = [...after.values()].flatMap((group) => {
    const previous = before.get(group.id);
    if (!previous) return [];
    const identitiesAdded = difference(group.identities, previous.identities).length;
    const identitiesRemoved = difference(previous.identities, group.identities).length;
    const renamed = previous.name !== group.name;
    if (!identitiesAdded && !identitiesRemoved && !renamed) return [];
    return [
      {
        id: group.id,
        name: group.name,
        ...(renamed ? { previousName: previous.name } : {}),
        identitiesAdded,
        identitiesRemoved,
      },
    ];
  });

  const usbAllowlistChanged =
    groupsAdded.length > 0 || groupsRemoved.length > 0 || groupsChanged.length > 0;
  const operations: DlpPolicyOperation[] = [];
  if (rulesEnabled.length) operations.push('rules-enabled');
  if (rulesDisabled.length) operations.push('rules-disabled');
  if (rulesEnabled.some((id) => PRIVACY_REVIEW_RULE_IDS.has(id))) {
    operations.push('privacy-rules-enabled');
  }
  if (fingerprintsAdded.length) operations.push('fingerprints-added');
  if (fingerprintsRemoved.length) operations.push('fingerprints-removed');
  if (textAdded.length) operations.push('text-fingerprints-added');
  if (textRemoved.length) operations.push('text-fingerprints-removed');
  if (!published.quarantineExactFingerprints && draft.quarantineExactFingerprints) {
    operations.push('quarantine-enabled');
  }
  if (published.quarantineExactFingerprints && !draft.quarantineExactFingerprints) {
    operations.push('quarantine-disabled');
  }
  if (!published.usbControl.enabled && draft.usbControl.enabled) operations.push('usb-enabled');
  if (published.usbControl.enabled && !draft.usbControl.enabled) operations.push('usb-disabled');
  if (usbAllowlistChanged) operations.push('usb-allowlist-changed');
  const usbEngineChanged = published.usbControl.engine !== draft.usbControl.engine;
  const usbAccessChanged = published.usbControl.access !== draft.usbControl.access;
  if (usbEngineChanged) operations.push('usb-engine-changed');
  if (usbAccessChanged) operations.push('usb-access-changed');
  if (published.usbControl.supportedPlanConfirmed !== draft.usbControl.supportedPlanConfirmed) {
    operations.push('usb-plan-confirmation-changed');
  }
  const encryptionBefore = published.egressProtection;
  const encryptionAfter = draft.egressProtection;
  const rootsAdded = difference(encryptionAfter.egressRoots, encryptionBefore.egressRoots);
  const rootsRemoved = difference(encryptionBefore.egressRoots, encryptionAfter.egressRoots);
  const encryptionKeyChanged = encryptionBefore.recipient !== encryptionAfter.recipient;
  const encryptionFoldersChanged = rootsAdded.length > 0 || rootsRemoved.length > 0;
  if (encryptionBefore.mode === 'off' && encryptionAfter.mode === 'egress') {
    operations.push('encryption-enabled');
  }
  if (encryptionBefore.mode === 'egress' && encryptionAfter.mode === 'off') {
    operations.push('encryption-disabled');
  }
  if (encryptionKeyChanged) operations.push('encryption-key-changed');
  if (encryptionFoldersChanged) operations.push('encryption-folders-changed');
  if (published.policyVersion !== draft.policyVersion) operations.push('policy-version-changed');
  const egressBefore = published.egressControl ?? DISABLED_EGRESS_CONTROL;
  const egressAfter = draft.egressControl ?? DISABLED_EGRESS_CONTROL;
  if (!egressBefore.enabled && egressAfter.enabled) operations.push('egress-enabled');
  if (egressBefore.enabled && !egressAfter.enabled) operations.push('egress-disabled');
  const egressChanged =
    egressBefore.action !== egressAfter.action ||
    [...egressBefore.zones].sort().join(',') !== [...egressAfter.zones].sort().join(',');
  if (egressAfter.enabled && egressBefore.enabled && egressChanged)
    operations.push('egress-changed');
  // Encender EDM, shingling u OCR es un cambio de privacidad: queda en la vista previa.
  const depthBefore = published.detectionDepth ?? DISABLED_DETECTION_DEPTH;
  const depthAfter = draft.detectionDepth ?? DISABLED_DETECTION_DEPTH;
  const depthEnabled = (['edm', 'shingling', 'ocr'] as const).some(
    (id) => !depthBefore[id].enabled && depthAfter[id].enabled,
  );
  const depthDisabled = (['edm', 'shingling', 'ocr'] as const).some(
    (id) => depthBefore[id].enabled && !depthAfter[id].enabled,
  );
  if (depthEnabled) operations.push('detection-depth-enabled');
  if (depthDisabled) operations.push('detection-depth-disabled');
  if (!sameDetectionDepth(depthBefore, depthAfter) && !depthEnabled && !depthDisabled) {
    operations.push('detection-depth-changed');
  }

  // Acciones que modifican el equipo: cuarentena (mueve archivos) y USB (restringe dispositivos).
  // Agregar huellas con la cuarentena activa también mueve archivos nuevos.
  const requiresImpactReview =
    operations.includes('quarantine-enabled') ||
    (draft.quarantineExactFingerprints && fingerprintsAdded.length > 0) ||
    operations.includes('usb-enabled') ||
    operations.includes('usb-disabled') ||
    (draft.usbControl.enabled && (usbAllowlistChanged || usbEngineChanged || usbAccessChanged)) ||
    // La contención mueve archivos de los usuarios a cuarentena.
    (egressAfter.enabled &&
      egressAfter.action === 'quarantine' &&
      (operations.includes('egress-enabled') || operations.includes('egress-changed'))) ||
    // El cifrado al salir reemplaza la copia que sale del equipo por un archivo .rabbit.
    encryptionBefore.mode !== encryptionAfter.mode ||
    (encryptionAfter.mode === 'egress' && (encryptionKeyChanged || encryptionFoldersChanged));

  return {
    hasChanges: operations.length > 0,
    requiresImpactReview,
    operations,
    policyVersion: { from: published.policyVersion, to: draft.policyVersion },
    rules: { enabled: rulesEnabled, disabled: rulesDisabled },
    fingerprints: {
      added: fingerprintsAdded.length,
      removed: fingerprintsRemoved.length,
      addedSha256: fingerprintsAdded.slice(0, FINGERPRINT_SAMPLE),
      removedSha256: fingerprintsRemoved.slice(0, FINGERPRINT_SAMPLE),
      truncated:
        fingerprintsAdded.length > FINGERPRINT_SAMPLE ||
        fingerprintsRemoved.length > FINGERPRINT_SAMPLE,
    },
    textFingerprints: { added: textAdded.length, removed: textRemoved.length },
    egressControl: { from: egressBefore, to: egressAfter },
    detectionDepth: { from: depthBefore, to: depthAfter },
    quarantine: {
      from: published.quarantineExactFingerprints,
      to: draft.quarantineExactFingerprints,
      changed: published.quarantineExactFingerprints !== draft.quarantineExactFingerprints,
    },
    usbControl: {
      enabled: { from: published.usbControl.enabled, to: draft.usbControl.enabled },
      engine: { from: published.usbControl.engine, to: draft.usbControl.engine },
      access: { from: published.usbControl.access, to: draft.usbControl.access },
      supportedPlanConfirmed: {
        from: published.usbControl.supportedPlanConfirmed,
        to: draft.usbControl.supportedPlanConfirmed,
      },
      groupsAdded,
      groupsRemoved,
      groupsChanged,
    },
    egressProtection: {
      mode: { from: encryptionBefore.mode, to: encryptionAfter.mode },
      recipientChanged: encryptionKeyChanged,
      rootsAdded,
      rootsRemoved,
    },
  };
}

/**
 * Alcance de una publicación: equipos inscritos que la recibirán y la revisión que cada uno
 * confirmó por última vez. Solo cuenta; no expone nombres de equipo.
 */
export function endpointImpact(
  endpoints: readonly DlpEndpointRecord[],
  publishedRevision: number,
  now: Date,
  onlineWindowMs: number,
) {
  const active = endpoints.filter((endpoint) => endpoint.enrolledAt && !endpoint.revokedAt);
  const receiving = active.filter((endpoint) => endpoint.credentialVersion === 1);
  const revisions = new Map<number, number>();
  let online = 0;
  let usbReporting = 0;
  let usbNotApplicable = 0;
  for (const endpoint of receiving) {
    revisions.set(endpoint.appliedRevision, (revisions.get(endpoint.appliedRevision) ?? 0) + 1);
    if (endpoint.lastSeenAt && now.getTime() - endpoint.lastSeenAt.getTime() <= onlineWindowMs) {
      online += 1;
    }
    if (endpoint.usbControlStatus === 'not-applicable') usbNotApplicable += 1;
    else if (endpoint.usbControlStatus) usbReporting += 1;
  }
  return {
    enrolledEndpoints: active.length,
    affectedEndpoints: receiving.length,
    reEnrollmentRequired: active.length - receiving.length,
    online,
    offline: receiving.length - online,
    pendingPublishedRevision: receiving.filter(
      (endpoint) => endpoint.appliedRevision < (endpoint.desiredRevision ?? publishedRevision),
    ).length,
    confirmedRevisions: [...revisions.entries()]
      .sort((a, b) => b[0] - a[0])
      .map(([revision, count]) => ({ revision, endpoints: count })),
    usbControl: {
      reporting: usbReporting,
      notApplicable: usbNotApplicable,
      unknown: receiving.length - usbReporting - usbNotApplicable,
    },
  };
}

/** Método de recuperación: no hay «deshacer»; se republican los valores previos como revisión nueva. */
export function recoveryPlan(publishedRevision: number, operations: readonly DlpPolicyOperation[]) {
  const steps = [
    publishedRevision > 0
      ? `Para revertir, vuelve a publicar los valores de la revisión ${publishedRevision} como una revisión nueva y comprueba los acuses de los equipos.`
      : 'Para revertir, publica los valores iniciales como una revisión nueva y comprueba los acuses de los equipos.',
    'Los equipos sin conexión aplicarán la revisión al reconectar; programa su verificación.',
  ];
  if (operations.includes('quarantine-enabled') || operations.includes('fingerprints-added')) {
    steps.push(
      'Revertir la política no restaura archivos ya puestos en cuarentena: se restauran uno a uno con la herramienta local, que verifica la huella y nunca sobrescribe.',
    );
  }
  if (operations.some((operation) => operation.startsWith('usb-'))) {
    steps.push(
      'Después del acuse, revisa el estado USB efectivo por equipo y los conflictos con Intune o GPO.',
    );
  }
  if (operations.some((operation) => operation.startsWith('encryption-'))) {
    steps.push(
      'Revertir la política no descifra los archivos .rabbit: se abren uno a uno con la clave privada de la empresa.',
    );
  }
  return {
    method: 'republish-previous-values' as const,
    previousRevision: publishedRevision,
    text: steps.join(' '),
  };
}
