/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import { parseDlpSecretInventory } from '../../common/dlp_secrets';
import { DlpSecretsContent } from './dlp_secrets';

const FP = 'ab'.repeat(16);

describe('panel «Secretos encontrados»', () => {
  it('muestra huella corta, tipo, extracto enmascarado, archivos y salida; un renglón por secreto', () => {
    const inventory = parseDlpSecretInventory({ host: 'PC-DEV-01', window: '30d' }, {
      hits: {
        total: 2,
        hits: ['C:\\a\\.env', 'C:\\b\\notas.txt'].map((path, index) => ({
          _id: String(index),
          _source: {
            timestamp: `2026-12-2${index}T10:00:00Z`,
            rule: { id: index ? '101132' : '101111' },
            data: { yara_rule_id: 'B89_CRED_GITHUB_TOKEN', file_path: path, match_excerpt: 'token=[ghp_••••••••9z]', secret_fingerprint: FP, egress_zone: index ? 'usb' : undefined },
          },
        })),
      },
    });
    const html = renderToStaticMarkup(<DlpSecretsContent host="PC-DEV-01" inventory={inventory} />);
    expect(html).toContain('Secretos encontrados');
    expect(html).toContain(FP.slice(0, 12));
    expect(html).toContain('Token de acceso de GitHub');
    expect(html).toContain('Formato: ghp_');
    expect(html).toContain('Proveedor: GitHub');
    expect(html).toContain('inventariado, no alerta');
    expect(html).toContain('token=[ghp_••••••••9z]');
    expect(html).toContain('2 archivos');
    expect(html).toContain('notas.txt');
    expect(html).toContain('memoria USB');
    // Tabla por secreto (encabezado + 1) y tabla por archivo (encabezado + el .env en reposo).
    expect(html.match(/<tr/gu)).toHaveLength(4);
    expect(html).toContain('Por archivo');
  });

  it('agrupa por archivo: un archivo con varios secretos es un renglón que los lista', () => {
    const FP2 = 'cd'.repeat(16);
    const inventory = parseDlpSecretInventory({ host: 'PC-DEV-01', window: '30d' }, {
      hits: {
        total: 2,
        hits: [
          { _id: '1', _source: { timestamp: '2026-12-20T10:00:00Z', rule: { id: '101111' }, data: { yara_rule_id: 'B89_CRED_AWS_ACCESS_KEY_PAIR', file_path: 'C:\\repo\\config.yml', file_name: 'config.yml', secret_fingerprint: FP, secret_fingerprints: `${FP},${FP2}`, secret_count: 2 } } },
          { _id: '2', _source: { timestamp: '2026-12-20T10:00:01Z', rule: { id: '101111' }, data: { yara_rule_id: 'B89_SECRET_DATABASE_CONNECTION', file_path: 'C:\\repo\\config.yml', file_name: 'config.yml', secret_fingerprint: FP2 } } },
        ],
      },
    });
    expect(inventory.files).toHaveLength(1);
    expect(inventory.files[0]).toMatchObject({ envFile: false, secretCount: 2 });
    const html = renderToStaticMarkup(<DlpSecretsContent host="PC-DEV-01" inventory={inventory} />);
    expect(html).toContain('2 secretos');
    expect(html).toContain('Par de claves de acceso de AWS');
    expect(html).toContain('AKIA');
    expect(html).toContain('Cadena de conexión a base de datos con contraseña');
    expect(html).toContain('Alerta una vez si trae un secreto nuevo');
  });

  it('un hallazgo sin huella se marca como de agente anterior', () => {
    const inventory = parseDlpSecretInventory({ host: 'PC-1', window: '7d' }, {
      hits: { total: 1, hits: [{ _id: '1', _source: { timestamp: '2026-12-20T10:00:00Z', rule: { id: '101110' }, data: { yara_rule_id: 'B89_PII_PERU_RUC_CONTEXTUAL', file_path: 'C:\\r.xlsx' } } }] },
    });
    expect(renderToStaticMarkup(<DlpSecretsContent host="PC-1" inventory={inventory} />)).toContain('agente anterior, sin huella');
  });
});
