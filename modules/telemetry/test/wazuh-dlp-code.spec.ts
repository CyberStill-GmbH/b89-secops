import { describe, expect, it } from 'vitest';
import { isDlpCodeFileName, projectDlpFinding } from '../src/index.js';

describe('isDlpCodeFileName (N22, código fuente solo inventario)', () => {
  it('marca código fuente y carpetas de dependencias', () => {
    for (const name of ['app.js', 'main.go', 'C:\\repo\\src\\db.TS', 'x/script.py', 'Program.cs', 'deploy.sh', 'C:\\r\\node_modules\\pkg\\README.md', '/home/u/.venv/lib/a.txt', 'C:\\p\\web\\.next\\dev\\cache\\turbopack\\d1\\00006583.sst', 'C:\\p\\api\\bin\\Debug\\app.dll.config']) {
      expect(isDlpCodeFileName(name), name).toBe(true);
    }
  });
  it('no marca configuración ni documentos', () => {
    for (const name of ['config.yml', 'appsettings.json', 'credenciales.txt', 'Clientes.xlsx', 'web.config', 'app.properties', 'nodejs.txt', '']) {
      expect(isDlpCodeFileName(name), name).toBe(false);
    }
  });
  it('marca codeFile en el hallazgo, no envFile', () => {
    const facts = projectDlpFinding({ agent: { id: '012' }, data: { integration: 'b89_ferrispector', file_path: 'C:\\repo\\app.js', yara_rule_id: 'B89_SECRET_CREDENTIAL_ASSIGNMENT' } });
    expect(facts?.['codeFile']).toBe(true);
    expect(facts?.['envFile']).toBeUndefined();
  });
});
