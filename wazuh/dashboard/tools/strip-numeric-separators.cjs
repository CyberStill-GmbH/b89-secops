// El optimizer de OSD 2.19 (webpack 4 / acorn) no entiende separadores numéricos (`60_000`).
// Se quitan en la COPIA del plugin que se compila; el código fuente no cambia. Lo usan los dos
// caminos de compilación, para que no diverjan: wazuh/dashboard/build.sh (paquete .deb, CI) e
// infra/local/wazuh-dashboard/build-plugins.sh (zips locales).
//   node strip-numeric-separators.cjs <dir>
'use strict';
const fs = require('fs');
const path = require('path');

// \b delante: no toca identificadores (v2_1); solo literales que empiezan por dígito.
const SEPARATED_NUMBER = /\b\d+(?:_\d+)+\b/g;

function stripSource(src) {
  return src.replace(SEPARATED_NUMBER, (m) => m.replace(/_/g, ''));
}

function stripTree(root) {
  let changed = 0;
  (function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!['node_modules', 'build', 'target'].includes(entry.name)) walk(p);
      } else if (/\.(ts|tsx|js|mjs)$/.test(entry.name)) {
        const src = fs.readFileSync(p, 'utf8');
        const out = stripSource(src);
        if (out !== src) {
          fs.writeFileSync(p, out);
          changed++;
        }
      }
    }
  })(root);
  return changed;
}

module.exports = { stripSource, stripTree };

if (require.main === module) {
  const root = process.argv[2];
  if (!root || !fs.statSync(root).isDirectory()) {
    console.error('uso: node strip-numeric-separators.cjs <dir>');
    process.exit(2);
  }
  console.log(`separadores numéricos quitados en ${stripTree(root)} ficheros de ${root}`);
}
