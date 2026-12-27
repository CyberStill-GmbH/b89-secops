# Huella de contenido textual

El extractor compara un PDF textual y un DOCX cuando conservan la misma secuencia de texto. Identifica el contenedor por su firma, extrae el cuerpo en orden, compone caracteres Unicode con NFKC, normaliza mayúsculas y espacios, y calcula SHA-256 con el prefijo de versión `text-v1`. Conserva signos y números. El resultado puede variar si la conversión altera el texto extraído, por ejemplo al reordenar columnas o insertar números de página.

**Estado:** biblioteca con pruebas y el mismo algoritmo que `rabbitdlp-protect fingerprint --in ARCHIVO`
(`../protect`). Desde Ferrispector PR #4 los agentes llaman al comando cuando la política trae un catálogo
`fingerprintsTextV1` no vacío; la API de B89 todavía no lo envía, así que en B89 sigue inactivo. Los vectores
compartidos están en [`vectors/manifest.json`](vectors/manifest.json); los comprueban esta suite y
`cargo test --locked` en `../protect`.

El ejecutable de prueba requiere Python 3.10 o posterior y la versión fijada de pypdf. Ejecuta estos comandos desde este directorio con un entorno Python dedicado.

```sh
python -m pip install --require-hashes -r requirements.txt
python -B -m unittest discover -s . -v
python fingerprint.py -- /ruta/archivo.pdf
```

Una huella se devuelve como JSON en stdout con código de salida 0. Una extracción no disponible se devuelve como JSON con la propiedad `error` y código 1. Los resultados son `no_text`, `unsupported_format`, `encrypted_document`, `limit_exceeded`, `invalid_document`, `unreadable_document`, `extractor_unavailable`, `extractor_failed` o `timed_out`. El contenido queda en memoria del proceso local y el comando suprime los diagnósticos internos del parser.

Se aplican límites de 8 MiB por archivo, 100 páginas PDF, 2 MiB para el XML del cuerpo DOCX, 2.000 entradas ZIP, 512.000 caracteres extraídos y 10 segundos por ejecución. La cobertura comprende texto PDF y el cuerpo DOCX. OCR, DOC binario, encabezados DOCX separados y coincidencias parciales están pendientes. El módulo es independiente del agente y la consola.
