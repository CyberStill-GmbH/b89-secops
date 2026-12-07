# Grupos Wazuh para Ferrispector

El manager usa grupos separados por sistema operativo. Cada grupo etiqueta los eventos del endpoint para que las alertas se puedan filtrar e investigar por plataforma. La lectura del archivo de eventos JSONL sigue configurada localmente por el instalador de Ferrispector; estos grupos no agregan una segunda fuente de logs.

| Grupo | Sistema | Etiquetas |
| --- | --- | --- |
| `dlp-windows` | Windows | `b89_dlp=ferrispector`, `b89_dlp_platform=windows` |
| `dlp-linux` | Linux | `b89_dlp=ferrispector`, `b89_dlp_platform=linux` |
| `dlp-macos` | macOS | `b89_dlp=ferrispector`, `b89_dlp_platform=macos` |

## Inscripción y asignación

En nuevas instalaciones Windows en las que el instalador también inscribe el agente Wazuh, solicita ambos grupos: `windows-workstations,dlp-windows`. Así conserva el grupo de estaciones de trabajo y añade el perfil DLP. Si Wazuh ya estaba instalado, asigna el grupo una vez desde el dashboard.

Para agentes ya inscritos, abre **Wazuh Dashboard → Agents management → Groups**, selecciona el grupo y añade los agentes correspondientes. Conserva los demás grupos del agente. En Linux y macOS, instala Ferrispector sobre el agente Wazuh inscrito y añade `dlp-linux` o `dlp-macos`. También se puede añadir sin reemplazar los grupos existentes desde el manager:

```sh
/var/ossec/bin/agent_groups -a -i <ID_DEL_AGENTE> -g dlp-linux
/var/ossec/bin/agent_groups -a -i <ID_DEL_AGENTE> -g dlp-macos
```

Ejecuta solo el comando correspondiente al sistema. No uses `-f`, porque reemplaza la lista de grupos del agente. Para inscripción inicial mediante `agent-auth`, solicita los grupos requeridos separados por coma, por ejemplo `-G linux-servers,dlp-linux`.

Después de asignarlo, confirma en el listado del agente que aparece el grupo correcto y revisa el estado de sincronización de la configuración compartida. Wazuh permite pertenecer a varios grupos; conserva los grupos de plataforma y añade el grupo DLP.

## Mantenimiento

Los archivos fuente están en `infra/wazuh/endpoint/agent-groups/`. `infra/aws-poweruser/scripts/setup-wazuh-content.sh` crea los grupos que falten, instala cada `agent.conf` y valida la configuración del manager antes de reiniciarlo. Las etiquetas sirven para identificar el producto y la plataforma; no conceden permisos ni habilitan acciones de respuesta.
