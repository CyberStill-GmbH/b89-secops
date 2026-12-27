import { describe, expect, it } from 'vitest';
import { isDlpDeveloperGroupName } from '../src/runtime/secops-runtime.js';

describe('isDlpDeveloperGroupName (N22: código fuente sin alerta solo para desarrollo)', () => {
  it('reconoce grupos de desarrollo', () => {
    for (const name of ['Desarrollo', 'Equipo de desarrolladores', 'Developers', 'DEV', 'Devs backend', 'Seguridad y Riesgos', 'TI', 'Equipo IT', 'Tecnología', 'Sistemas', 'Infraestructura', 'Soporte TI', 'DevOps', 'QA']) {
      expect(isDlpDeveloperGroupName(name), name).toBe(true);
    }
  });
  it('no confunde otros grupos', () => {
    for (const name of ['Seguridad', 'Finanzas', 'Device control', 'Operaciones', 'Comercial', 'Gestión de títulos']) {
      expect(isDlpDeveloperGroupName(name), name).toBe(false);
    }
  });
});
