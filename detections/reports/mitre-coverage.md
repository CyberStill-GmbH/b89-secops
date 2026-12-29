# B89 SOC · Cobertura MITRE ATT&CK

> Generado por `python3 detections/tools/b89_detections.py coverage` con el ruleset oficial de Wazuh 4.14.8 (`--official`). No editar a mano. Fuente: el XML de las reglas B89 (`<mitre><id>`), no las intenciones.

## Resumen

| Métrica | Antes del programa | Con el programa |
| --- | ---: | ---: |
| Reglas B89 | 257 | 475 |
| Reglas con técnica MITRE | 147 | 308 |
| Técnicas y subtécnicas cubiertas | 64 | 89 |
| Técnicas padre cubiertas | 42 | 54 |
| Tácticas con al menos una técnica | 13/14 | 14/14 |

Técnicas nuevas con el programa: `T1021.004`, `T1040`, `T1046`, `T1053.003`, `T1053.006`, `T1059.004`, `T1078.003`, `T1090.003`, `T1098.005`, `T1105`, `T1110.004`, `T1114.002`, `T1133`, `T1213.002`, `T1490`, `T1505.003`, `T1543.002`, `T1548`, `T1556`, `T1556.003`, `T1571`, `T1572`, `T1595.002`, `T1609`, `T1610`.

## Matriz por táctica

| Táctica | Técnicas | Detalle (técnica → reglas B89) |
| --- | ---: | --- |
| Reconocimiento (TA0043) | 3 | `T1595` Active Scanning → 101513, 101519, 101522, 101741, 101742, 101837, 101862, 101870 …<br>`T1595.002` Active Scanning: Vulnerability Scanning → 101740, 101835, 102007, 102011, 102012, 102185, 102186, 102190 …<br>`T1595.003` Active Scanning: Wordlist Scanning → 101516, 101517, 101836, 101840, 102013, 102014 |
| Desarrollo de recursos (TA0042) | 1 | `T1584.002` Compromise Infrastructure: DNS Server → 101503 |
| Acceso inicial (TA0001) | 7 | `T1078` Valid Accounts → 101531, 101533, 101537, 101545, 101547, 101845, 101860, 101861 …<br>`T1078.003` Valid Accounts: Local Accounts → 101750, 101761, 101762, 101763, 101820, 101821, 101865, 101874<br>`T1078.004` Valid Accounts: Cloud Accounts → 100505, 100530, 101205, 101605, 101606, 101609, 101700, 101703 …<br>`T1133` External Remote Services → 101809, 101867<br>`T1190` Exploit Public-Facing Application → 101455, 101456, 101457, 101458, 101513, 101539, 101540, 101541 …<br>`T1195` Supply Chain Compromise → 101218<br>`T1195.002` Supply Chain Compromise: Compromise Software Supply Chain → 102034, 102044 |
| Ejecución (TA0002) | 10 | `T1053.003` Scheduled Task/Job: Cron → 101757<br>`T1053.005` Scheduled Task/Job: Scheduled Task → 101211<br>`T1053.006` Scheduled Task/Job: Systemd Timers → 101756<br>`T1059` Command and Scripting Interpreter → 101201, 101219<br>`T1059.001` Command and Scripting Interpreter: PowerShell → 101210<br>`T1059.004` Command and Scripting Interpreter: Unix Shell → 101803, 101807, 101812, 101814<br>`T1204` User Execution → 101201, 101219, 101402, 101403, 101410, 101411, 101720, 101722 …<br>`T1204.002` User Execution: Malicious File → 101100<br>`T1609` Container Administration Command → 101850, 101851<br>`T1610` Deploy Container → 101852 |
| Persistencia (TA0003) | 24 | `T1053.003` Scheduled Task/Job: Cron → 101757<br>`T1053.005` Scheduled Task/Job: Scheduled Task → 101211<br>`T1053.006` Scheduled Task/Job: Systemd Timers → 101756<br>`T1078` Valid Accounts → 101531, 101533, 101537, 101545, 101547, 101845, 101860, 101861 …<br>`T1078.003` Valid Accounts: Local Accounts → 101750, 101761, 101762, 101763, 101820, 101821, 101865, 101874<br>`T1078.004` Valid Accounts: Cloud Accounts → 100505, 100530, 101205, 101605, 101606, 101609, 101700, 101703 …<br>`T1098` Account Manipulation → 100545, 101506, 101630, 101631, 101633, 101938, 101940, 101941 …<br>`T1098.001` Account Manipulation: Additional Cloud Credentials → 100523<br>`T1098.002` Account Manipulation: Additional Email Delegate Permissions → 100513<br>`T1098.003` Account Manipulation: Additional Cloud Roles → 100520, 100521, 101206, 101632, 101634, 101700, 101704, 101710<br>`T1098.004` Account Manipulation: SSH Authorized Keys → 101755, 102038<br>`T1098.005` Account Manipulation: Device Registration → 101701<br>`T1098.007` Account Manipulation: Additional Local or Domain Groups → 101207, 101300, 101752<br>`T1133` External Remote Services → 101809, 101867<br>`T1136.003` Create Account: Cloud Account → 101631<br>`T1176` Software Extensions → 102058<br>`T1505.003` Server Software Component: Web Shell → 101816<br>`T1543.002` Create or Modify System Process: Systemd Service → 101756<br>`T1543.003` Create or Modify System Process: Windows Service → 101211<br>`T1547` Boot or Logon Autostart Execution → 101212<br>`T1556` Modify Authentication Process → 101760<br>`T1556.003` Modify Authentication Process: Pluggable Authentication Modules → 101759<br>`T1556.006` Modify Authentication Process: Multi-Factor Authentication → 100526, 101701<br>`T1556.009` Modify Authentication Process: Conditional Access Policies → 100525 |
| Escalada de privilegios (TA0004) | 21 | `T1053.003` Scheduled Task/Job: Cron → 101757<br>`T1053.005` Scheduled Task/Job: Scheduled Task → 101211<br>`T1053.006` Scheduled Task/Job: Systemd Timers → 101756<br>`T1078` Valid Accounts → 101531, 101533, 101537, 101545, 101547, 101845, 101860, 101861 …<br>`T1078.003` Valid Accounts: Local Accounts → 101750, 101761, 101762, 101763, 101820, 101821, 101865, 101874<br>`T1078.004` Valid Accounts: Cloud Accounts → 100505, 100530, 101205, 101605, 101606, 101609, 101700, 101703 …<br>`T1098` Account Manipulation → 100545, 101506, 101630, 101631, 101633, 101938, 101940, 101941 …<br>`T1098.001` Account Manipulation: Additional Cloud Credentials → 100523<br>`T1098.002` Account Manipulation: Additional Email Delegate Permissions → 100513<br>`T1098.003` Account Manipulation: Additional Cloud Roles → 100520, 100521, 101206, 101632, 101634, 101700, 101704, 101710<br>`T1098.004` Account Manipulation: SSH Authorized Keys → 101755, 102038<br>`T1098.005` Account Manipulation: Device Registration → 101701<br>`T1098.007` Account Manipulation: Additional Local or Domain Groups → 101207, 101300, 101752<br>`T1484` Domain or Tenant Policy Modification → 101635, 101636, 101935, 101936, 101937, 101962, 101963<br>`T1484.001` Domain or Tenant Policy Modification: Group Policy Modification → 101303<br>`T1484.002` Domain or Tenant Policy Modification: Trust Modification → 100524<br>`T1543.002` Create or Modify System Process: Systemd Service → 101756<br>`T1543.003` Create or Modify System Process: Windows Service → 101211<br>`T1547` Boot or Logon Autostart Execution → 101212<br>`T1548` Abuse Elevation Control Mechanism → 101752<br>`T1548.003` Abuse Elevation Control Mechanism: Sudo and Sudo Caching → 101214, 101758 |
| Evasión de defensas (TA0005) | 24 | `T1027` Obfuscated Files or Information → 101210<br>`T1070.001` Indicator Removal: Clear Windows Event Logs → 101208, 101302<br>`T1078` Valid Accounts → 101531, 101533, 101537, 101545, 101547, 101845, 101860, 101861 …<br>`T1078.003` Valid Accounts: Local Accounts → 101750, 101761, 101762, 101763, 101820, 101821, 101865, 101874<br>`T1078.004` Valid Accounts: Cloud Accounts → 100505, 100530, 101205, 101605, 101606, 101609, 101700, 101703 …<br>`T1484` Domain or Tenant Policy Modification → 101635, 101636, 101935, 101936, 101937, 101962, 101963<br>`T1484.001` Domain or Tenant Policy Modification: Group Policy Modification → 101303<br>`T1484.002` Domain or Tenant Policy Modification: Trust Modification → 100524<br>`T1535` Unused/Unsupported Cloud Regions → 101611, 101612<br>`T1548` Abuse Elevation Control Mechanism → 101752<br>`T1548.003` Abuse Elevation Control Mechanism: Sudo and Sudo Caching → 101214, 101758<br>`T1550.001` Use Alternate Authentication Material: Application Access Token → 101531, 101545<br>`T1556` Modify Authentication Process → 101760<br>`T1556.003` Modify Authentication Process: Pluggable Authentication Modules → 101759<br>`T1556.006` Modify Authentication Process: Multi-Factor Authentication → 100526, 101701<br>`T1556.009` Modify Authentication Process: Conditional Access Policies → 100525<br>`T1562` Impair Defenses → 101202, 101504, 101636, 101945, 101946, 101947, 101948, 101951<br>`T1562.001` Impair Defenses: Disable or Modify Tools → 101209, 101405, 101406, 101622, 101623, 101624, 101625, 101712 …<br>`T1562.002` Impair Defenses: Disable Windows Event Logging → 101301<br>`T1562.007` Impair Defenses: Disable or Modify Cloud Firewall → 101216, 101505, 101640, 101641, 101642<br>`T1562.008` Impair Defenses: Disable or Modify Cloud Logs → 100527, 100528, 101615, 101620, 101621, 101644, 101710, 101711 …<br>`T1564.008` Hide Artifacts: Email Hiding Rules → 100510, 100511, 100536, 101702<br>`T1599` Network Boundary Bridging → 101643<br>`T1610` Deploy Container → 101852 |
| Acceso a credenciales (TA0006) | 14 | `T1003.006` OS Credential Dumping: DCSync → 101306<br>`T1040` Network Sniffing → 101813<br>`T1110` Brute Force → 100505, 101607, 101842, 101872, 101873, 101875, 101876, 102025<br>`T1110.001` Brute Force: Password Guessing → 100503, 101213, 101608, 101713, 101750, 101844, 101845, 102016 …<br>`T1110.003` Brute Force: Password Spraying → 100504, 101307, 101703, 101846<br>`T1110.004` Brute Force: Credential Stuffing → 102018, 102019<br>`T1528` Steal Application Access Token → 100522<br>`T1552.001` Unsecured Credentials: Credentials In Files → 101111<br>`T1556` Modify Authentication Process → 101760<br>`T1556.003` Modify Authentication Process: Pluggable Authentication Modules → 101759<br>`T1556.006` Modify Authentication Process: Multi-Factor Authentication → 100526, 101701<br>`T1556.009` Modify Authentication Process: Conditional Access Policies → 100525<br>`T1558.003` Steal or Forge Kerberos Tickets: Kerberoasting → 101304<br>`T1558.004` Steal or Forge Kerberos Tickets: AS-REP Roasting → 101305 |
| Descubrimiento (TA0007) | 2 | `T1040` Network Sniffing → 101813<br>`T1046` Network Service Discovery → 101813, 101815, 101882, 102193 |
| Movimiento lateral (TA0008) | 2 | `T1021.004` Remote Services: SSH → 101750, 101760, 101761, 101762, 101763, 101820, 101821, 101865 …<br>`T1550.001` Use Alternate Authentication Material: Application Access Token → 101531, 101545 |
| Recolección (TA0009) | 6 | `T1114` Email Collection → 100529<br>`T1114.002` Email Collection: Remote Email Collection → 100531, 100532, 100533, 100539, 100540, 100541, 100543, 100544<br>`T1114.003` Email Collection: Email Forwarding Rule → 100510, 100512, 100514, 101702<br>`T1115` Clipboard Data → 101132<br>`T1213.002` Data from Information Repositories: Sharepoint → 101902, 101903, 101908, 101949, 101950, 101951<br>`T1530` Data from Cloud Storage → 101650, 101651, 101652, 101902, 101903, 101904, 101906, 101911 … |
| Comando y control (TA0011) | 5 | `T1071` Application Layer Protocol → 101203, 101807, 101808, 101814, 101816, 101864, 101866, 101883 …<br>`T1090.003` Proxy: Multi-hop Proxy → 101861, 101863, 101868, 101909<br>`T1105` Ingress Tool Transfer → 101886<br>`T1571` Non-Standard Port → 101800, 101803, 101805, 101812, 101818<br>`T1572` Protocol Tunneling → 101887 |
| Exfiltración (TA0010) | 5 | `T1048` Exfiltration Over Alternative Protocol → 102225<br>`T1052.001` Exfiltration Over Physical Medium: Exfiltration over USB → 101119, 101120, 101132, 101133, 101134, 101136, 102203, 102204 …<br>`T1537` Transfer Data to Cloud Account → 101645, 101927, 101928, 101930, 101965, 101968<br>`T1567` Exfiltration Over Web Service → 100515, 101532, 101926, 101948, 101965, 101966, 101967, 101972 …<br>`T1567.002` Exfiltration Over Web Service: Exfiltration to Cloud Storage → 101132 |
| Impacto (TA0040) | 5 | `T1485` Data Destruction → 101507, 101656, 101657, 101917, 101918, 101920, 102041, 102045 …<br>`T1490` Inhibit System Recovery → 101920<br>`T1496` Resource Hijacking → 101612<br>`T1499` Endpoint Denial of Service → 101521, 101841<br>`T1565.001` Data Manipulation: Stored Data Manipulation → 101537 |

## Brechas priorizadas para el entorno B89

Prioridad según el entorno (M365/Entra, AWS, Linux, Windows/AD, SaaS). «Parcial» = solo la técnica padre o
una subtécnica hermana. «Bloqueo» dice qué hace falta para cerrarla (ver backlog en docs/17).

| Prioridad | Cubiertas | Parciales | Brechas |
| --- | ---: | ---: | ---: |
| Alta | 21 | 0 | 7 |
| Media | 18 | 1 | 6 |
| Baja | 3 | 0 | 4 |

| Prio. | Técnica | Estado | Entorno | Reglas B89 | Reglas oficiales | Bloqueo | Datos necesarios |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| Alta | `T1003.001` OS Credential Dumping: LSASS Memory | brecha | windows | — | 1 | Agentes en endpoints | Sysmon 10 sobre lsass |
| Alta | `T1003.006` OS Credential Dumping: DCSync | cubierta | ad | 101306 | 0 | Agentes en endpoints | 4662 en DC |
| Alta | `T1059.001` Command and Scripting Interpreter: PowerShell | cubierta | windows | 101210 | 19 | Agentes en endpoints | PowerShell 4104 (opt-in con gate de privacidad) |
| Alta | `T1078.004` Valid Accounts: Cloud Accounts | cubierta | m365, entra, aws | 100505, 100530, 101205, 101605, 101606, 101609 | 6 | Hay datos hoy | Sign-ins de Entra/O365 y ConsoleLogin de AWS |
| Alta | `T1098.001` Account Manipulation: Additional Cloud Credentials | cubierta | entra, aws | 100523 | 4 | Hay datos hoy | Credenciales en app/SP (O365) y CreateAccessKey (AWS) |
| Alta | `T1098.003` Account Manipulation: Additional Cloud Roles | cubierta | entra, aws | 100520, 100521, 101206, 101632, 101634, 101700 | 6 | Hay datos hoy | Add member to role (O365) y IAM/Identity Center (AWS) |
| Alta | `T1098.004` Account Manipulation: SSH Authorized Keys | cubierta | linux | 101755, 102038 | 0 | Hay datos hoy | FIM realtime /root/.ssh |
| Alta | `T1110.001` Brute Force: Password Guessing | cubierta | m365, linux, aws | 100503, 101213, 101608, 101713, 101750, 101844 | 5 | Hay datos hoy | sshd del agente 001; ConsoleLogin AWS |
| Alta | `T1110.003` Brute Force: Password Spraying | cubierta | m365, entra | 100504, 101307, 101703, 101846 | 0 | Permiso de Entra | UserLoginFailed (Audit.AzureActiveDirectory); hoy bloqueado por ActivityFeed.Read |
| Alta | `T1114.003` Email Collection: Email Forwarding Rule | cubierta | m365 | 100510, 100512, 100514, 101702 | 2 | Hay datos hoy | Reglas de bandeja/transporte |
| Alta | `T1136.003` Create Account: Cloud Account | cubierta | aws, entra | 101631 | 1 | Hay datos hoy | CreateUser IAM; Add user (Entra) |
| Alta | `T1190` Exploit Public-Facing Application | cubierta | saas, aws | 101455, 101456, 101457, 101458, 101513, 101539 | 18 | Hay datos hoy | Snyk + WAF de Cloudflare |
| Alta | `T1204.002` User Execution: Malicious File | cubierta | windows | 101100 | 7 | Agentes en endpoints | Sysmon 1 en estaciones (grupo windows-telemetry-extended, gate de privacidad) |
| Alta | `T1484.002` Domain or Tenant Policy Modification: Trust Modification | cubierta | entra | 100524 | 0 | Hay datos hoy | Federación de dominio |
| Alta | `T1486` Data Encrypted for Impact | brecha | windows, linux | — | 2 | Agentes en endpoints | EDR (Bitdefender) + FIM de alto volumen |
| Alta | `T1490` Inhibit System Recovery | cubierta | windows, aws | 101920 | 0 | Agentes en endpoints | vssadmin/wbadmin (Sysmon 1); DeleteSnapshot/DeleteBackupVault en AWS |
| Alta | `T1528` Steal Application Access Token | cubierta | entra | 100522 | 0 | Hay datos hoy | Consent to application (O365) |
| Alta | `T1539` Steal Web Session Cookie | brecha | entra | — | 0 | Permiso de Entra | Reuso de token/sesión: Identity Protection (anomalousToken) |
| Alta | `T1548.003` Abuse Elevation Control Mechanism: Sudo and Sudo Caching | cubierta | linux | 101214, 101758 | 9 | Hay datos hoy | sudo y FIM de sudoers.d |
| Alta | `T1556.006` Modify Authentication Process: Multi-Factor Authentication | cubierta | entra | 100526, 101701 | 2 | Hay datos hoy | User registered security info |
| Alta | `T1556.009` Modify Authentication Process: Conditional Access Policies | cubierta | entra | 100525 | 0 | Hay datos hoy | Cambios de Conditional Access |
| Alta | `T1557` Adversary-in-the-Middle | brecha | entra | — | 0 | Permiso de Entra | Riesgo de sign-in (Identity Protection, P2) y token issuer anómalo |
| Alta | `T1562.001` Impair Defenses: Disable or Modify Tools | cubierta | aws, windows | 101209, 101405, 101406, 101622, 101623, 101624 | 16 | Hay datos hoy | GuardDuty/Config/SecurityHub; Bitdefender antimalware |
| Alta | `T1562.008` Impair Defenses: Disable or Modify Cloud Logs | cubierta | aws, m365 | 100527, 100528, 101615, 101620, 101621, 101644 | 3 | Hay datos hoy | StopLogging/DeleteTrail; Set-AdminAuditLogConfig |
| Alta | `T1564.008` Hide Artifacts: Email Hiding Rules | cubierta | m365 | 100510, 100511, 100536, 101702 | 0 | Hay datos hoy | Reglas de ocultación |
| Alta | `T1566.001` Phishing: Spearphishing Attachment | brecha | m365 | — | 0 | Presupuesto/licencia | Defender for Office 365 P2 |
| Alta | `T1566.002` Phishing: Spearphishing Link | brecha | m365 | — | 0 | Presupuesto/licencia | Defender for Office 365 (AlertInfo/ClickEvents) requiere licencia P2 |
| Alta | `T1621` Multi-Factor Authentication Request Generation | brecha | entra | — | 0 | Permiso de Entra | Logs de sign-in de Entra (Graph AuditLog.Read.All); el feed de O365 no trae la denegación MFA |
| Media | `T1021.001` Remote Services: Remote Desktop Protocol | brecha | windows | — | 8 | Agentes en endpoints | 4624 tipo 10 |
| Media | `T1021.004` Remote Services: SSH | cubierta | linux | 101750, 101760, 101761, 101762, 101763, 101820 | 8 | Hay datos hoy | sshd |
| Media | `T1053.003` Scheduled Task/Job: Cron | cubierta | linux | 101757 | 1 | Hay datos hoy | FIM realtime de cron |
| Media | `T1070.001` Indicator Removal: Clear Windows Event Logs | cubierta | windows, ad | 101208, 101302 | 2 | Agentes en endpoints | 1102 |
| Media | `T1087.004` Account Discovery: Cloud Account | brecha | entra, aws | — | 0 | Presupuesto/licencia | Lecturas masivas de Graph/IAM (read-only) |
| Media | `T1098.007` Account Manipulation: Additional Local or Domain Groups | cubierta | linux, ad | 101207, 101300, 101752 | 0 | Hay datos hoy | gpasswd y 4728/4732/4756 |
| Media | `T1195.001` Supply Chain Compromise: Compromise Software Dependencies and Development Tools | parcial | saas | — | 0 | Hay datos hoy | Snyk (paquetes maliciosos) |
| Media | `T1213.002` Data from Information Repositories: Sharepoint | cubierta | m365 | 101902, 101903, 101908, 101949, 101950, 101951 | 4 | Permiso de Entra | Audit.SharePoint (FileAccessed masivo) |
| Media | `T1219` Remote Access Software | brecha | windows | — | 0 | Agentes en endpoints | Inventario de software (syscollector) + Sysmon 3 |
| Media | `T1484.001` Domain or Tenant Policy Modification: Group Policy Modification | cubierta | ad | 101303 | 8 | Agentes en endpoints | 5136 GPO |
| Media | `T1496` Resource Hijacking | cubierta | aws | 101612 | 0 | Hay datos hoy | RunInstances en región no habitual, GuardDuty CryptoCurrency |
| Media | `T1505.003` Server Software Component: Web Shell | cubierta | linux | 101816 | 4 | Configuración | FIM de raíces web (no hay servidores web con agente aún) |
| Media | `T1530` Data from Cloud Storage | cubierta | aws, m365 | 101650, 101651, 101652, 101902, 101903, 101904 | 6 | Presupuesto/licencia | S3 data events (costo CloudTrail) y FileDownloaded de SharePoint |
| Media | `T1535` Unused/Unsupported Cloud Regions | cubierta | aws | 101611, 101612 | 0 | Hay datos hoy | Región no habitual |
| Media | `T1537` Transfer Data to Cloud Account | cubierta | aws | 101645, 101927, 101928, 101930, 101965, 101968 | 1 | Hay datos hoy | ModifySnapshotAttribute/PutBucketPolicy |
| Media | `T1543.002` Create or Modify System Process: Systemd Service | cubierta | linux | 101756 | 0 | Hay datos hoy | FIM realtime de systemd/system |
| Media | `T1552.005` Unsecured Credentials: Cloud Instance Metadata API | brecha | aws | — | 0 | Hay datos hoy | GuardDuty InstanceCredentialExfiltration |
| Media | `T1556.003` Modify Authentication Process: Pluggable Authentication Modules | cubierta | linux | 101759 | 0 | Hay datos hoy | FIM realtime de pam.d |
| Media | `T1558.003` Steal or Forge Kerberos Tickets: Kerberoasting | cubierta | ad | 101304 | 0 | Agentes en endpoints | 4769 RC4 en DC |
| Media | `T1562.007` Impair Defenses: Disable or Modify Cloud Firewall | cubierta | aws, saas | 101216, 101505, 101640, 101641, 101642 | 3 | Hay datos hoy | Security groups y WAF de Cloudflare |
| Media | `T1567` Exfiltration Over Web Service | cubierta | m365 | 100515, 101532, 101926, 101948, 101965, 101966 | 1 | Hay datos hoy | AnonymousLinkCreated |
| Media | `T1580` Cloud Infrastructure Discovery | brecha | aws | — | 0 | Presupuesto/licencia | Volumen de Describe*/List* (eventos read-only en CloudTrail: costo) |
| Media | `T1609` Container Administration Command | cubierta | linux | 101850, 101851 | 0 | Configuración | Auditoría de docker exec (auditd en el nodo) |
| Media | `T1610` Deploy Container | cubierta | linux | 101852 | 0 | Configuración | Eventos del daemon de Docker |
| Media | `T1611` Escape to Host | brecha | linux | — | 0 | Configuración | auditd + Falco/Tetragon (presupuesto de tiempo) |
| Baja | `T1485` Data Destruction | cubierta | aws, saas | 101507, 101656, 101657, 101917, 101918, 101920 | 11 | Hay datos hoy | DeleteBucket/DeleteZone |
| Baja | `T1498` Network Denial of Service | brecha | saas | — | 15 | Presupuesto/licencia | Analytics DDoS de Cloudflare (plan Enterprise para logs completos) |
| Baja | `T1531` Account Access Removal | brecha | entra, linux | — | 25 | Hay datos hoy | Borrado de usuarios |
| Baja | `T1584.002` Compromise Infrastructure: DNS Server | cubierta | saas | 101503 | 3 | Hay datos hoy | Auditoría DNS de Cloudflare |
| Baja | `T1595.002` Active Scanning: Vulnerability Scanning | cubierta | saas | 101740, 101835, 102007, 102011, 102012, 102185 | 2 | Hay datos hoy | WAF de Cloudflare |
| Baja | `T1648` Serverless Execution | brecha | aws | — | 0 | Hay datos hoy | CreateFunction/UpdateFunctionCode |
| Baja | `T1651` Cloud Administration Command | brecha | aws | — | 0 | Hay datos hoy | ssm:SendCommand |

## Reglas por técnica

| Técnica | Reglas B89 (nivel) |
| --- | --- |
| `T1003.006` OS Credential Dumping: DCSync | 101306 (6) |
| `T1021.004` Remote Services: SSH | 101750 (13), 101760 (10), 101761 (8), 101762 (11), 101763 (11), 101820 (10), 101821 (12), 101865 (13), 101868 (13) |
| `T1027` Obfuscated Files or Information | 101210 (10) |
| `T1040` Network Sniffing | 101813 (10) |
| `T1046` Network Service Discovery | 101813 (10), 101815 (10), 101882 (10), 102193 (8) |
| `T1048` Exfiltration Over Alternative Protocol | 102225 (8) |
| `T1052.001` Exfiltration Over Physical Medium: Exfiltration over USB | 101119 (3), 101120 (7), 101132 (12), 101133 (12), 101134 (14), 101136 (8), 102203 (8), 102204 (12), 102206 (8), 102207 (12), 102209 (12), 102210 (5), 102211 (10), 102213 (12) |
| `T1053.003` Scheduled Task/Job: Cron | 101757 (10) |
| `T1053.005` Scheduled Task/Job: Scheduled Task | 101211 (10) |
| `T1053.006` Scheduled Task/Job: Systemd Timers | 101756 (10) |
| `T1059` Command and Scripting Interpreter | 101201 (15), 101219 (13) |
| `T1059.001` Command and Scripting Interpreter: PowerShell | 101210 (10) |
| `T1059.004` Command and Scripting Interpreter: Unix Shell | 101803 (12), 101807 (10), 101812 (12), 101814 (12) |
| `T1070.001` Indicator Removal: Clear Windows Event Logs | 101208 (14), 101302 (13) |
| `T1071` Application Layer Protocol | 101203 (13), 101807 (10), 101808 (5), 101814 (12), 101816 (10), 101864 (12), 101866 (12), 101883 (12), 101885 (12), 101887 (6) |
| `T1078` Valid Accounts | 101531 (12), 101533 (2), 101537 (13), 101545 (12), 101547 (13), 101845 (13), 101860 (12), 101861 (12), 101871 (13), 101875 (12), 101876 (12), 102020 (8) |
| `T1078.003` Valid Accounts: Local Accounts | 101750 (13), 101761 (8), 101762 (11), 101763 (11), 101820 (10), 101821 (12), 101865 (13), 101874 (14) |
| `T1078.004` Valid Accounts: Cloud Accounts | 100505 (13), 100530 (14), 101205 (13), 101605 (13), 101606 (12), 101609 (8), 101700 (15), 101703 (13), 101711 (15), 101713 (13), 101904 (12), 101906 (10), 101907 (10), 101908 (12), 101909 (11), 101914 (11), 101941 (12) |
| `T1090.003` Proxy: Multi-hop Proxy | 101861 (12), 101863 (6), 101868 (13), 101909 (11) |
| `T1098` Account Manipulation | 100545 (3), 101506 (10), 101630 (8), 101631 (10), 101633 (8), 101938 (10), 101940 (11), 101941 (12), 102039 (10), 102052 (10), 102053 (8), 102059 (12) |
| `T1098.001` Account Manipulation: Additional Cloud Credentials | 100523 (10) |
| `T1098.002` Account Manipulation: Additional Email Delegate Permissions | 100513 (10) |
| `T1098.003` Account Manipulation: Additional Cloud Roles | 100520 (13), 100521 (9), 101206 (13), 101632 (12), 101634 (10), 101700 (15), 101704 (14), 101710 (15) |
| `T1098.004` Account Manipulation: SSH Authorized Keys | 101755 (12), 102038 (8) |
| `T1098.005` Account Manipulation: Device Registration | 101701 (14) |
| `T1098.007` Account Manipulation: Additional Local or Domain Groups | 101207 (13), 101300 (12), 101752 (10) |
| `T1105` Ingress Tool Transfer | 101886 (8) |
| `T1110` Brute Force | 100505 (13), 101607 (5), 101842 (5), 101872 (8), 101873 (10), 101875 (12), 101876 (12), 102025 (10) |
| `T1110.001` Brute Force: Password Guessing | 100503 (10), 101213 (12), 101608 (10), 101713 (13), 101750 (13), 101844 (10), 101845 (13), 102016 (10), 102017 (10), 102192 (10) |
| `T1110.003` Brute Force: Password Spraying | 100504 (12), 101307 (6), 101703 (13), 101846 (9) |
| `T1110.004` Brute Force: Credential Stuffing | 102018 (12), 102019 (12) |
| `T1114` Email Collection | 100529 (12) |
| `T1114.002` Email Collection: Remote Email Collection | 100531 (3), 100532 (6), 100533 (5), 100539 (3), 100540 (10), 100541 (10), 100543 (3), 100544 (10) |
| `T1114.003` Email Collection: Email Forwarding Rule | 100510 (12), 100512 (12), 100514 (11), 101702 (14) |
| `T1115` Clipboard Data | 101132 (12) |
| `T1133` External Remote Services | 101809 (3), 101867 (10) |
| `T1136.003` Create Account: Cloud Account | 101631 (10) |
| `T1176` Software Extensions | 102058 (7) |
| `T1190` Exploit Public-Facing Application | 101455 (10), 101456 (12), 101457 (13), 101458 (11), 101513 (10), 101539 (8), 101540 (12), 101541 (8), 101542 (12), 101543 (10), 101544 (8), 101730 (14), 101731 (12), 101733 (7), 101734 (10), 101740 (8), 101741 (11), 101831 (8), 101832 (8), 101833 (8), 101834 (10), 101837 (10), 101870 (12), 101871 (13), 101873 (10), 101874 (14), 102001 (2), 102002 (2), 102003 (2), 102004 (2), 102005 (2), 102006 (2), 102009 (10), 102010 (5), 102011 (8), 102012 (8), 102181 (3), 102182 (3), 102183 (3), 102184 (3), 102187 (8), 102188 (5), 102189 (10), 102196 (3) |
| `T1195` Supply Chain Compromise | 101218 (11) |
| `T1195.002` Supply Chain Compromise: Compromise Software Supply Chain | 102034 (9), 102044 (12) |
| `T1204` User Execution | 101201 (15), 101219 (13), 101402 (12), 101403 (10), 101410 (10), 101411 (13), 101720 (14), 101722 (15), 101723 (14) |
| `T1204.002` User Execution: Malicious File | 101100 (8) |
| `T1213` ? | 101532 (13) |
| `T1213.002` Data from Information Repositories: Sharepoint | 101902 (10), 101903 (12), 101908 (12), 101949 (7), 101950 (11), 101951 (9) |
| `T1484` Domain or Tenant Policy Modification | 101635 (10), 101636 (12), 101935 (8), 101936 (12), 101937 (12), 101962 (8), 101963 (12) |
| `T1484.001` Domain or Tenant Policy Modification: Group Policy Modification | 101303 (10) |
| `T1484.002` Domain or Tenant Policy Modification: Trust Modification | 100524 (14) |
| `T1485` Data Destruction | 101507 (12), 101656 (10), 101657 (12), 101917 (10), 101918 (13), 101920 (12), 102041 (9), 102045 (13), 102055 (9) |
| `T1490` Inhibit System Recovery | 101920 (12) |
| `T1496` Resource Hijacking | 101612 (12) |
| `T1499` Endpoint Denial of Service | 101521 (9), 101841 (9) |
| `T1505.003` Server Software Component: Web Shell | 101816 (10) |
| `T1528` Steal Application Access Token | 100522 (10) |
| `T1530` Data from Cloud Storage | 101650 (8), 101651 (10), 101652 (10), 101902 (10), 101903 (12), 101904 (12), 101906 (10), 101911 (10), 101913 (7), 101914 (11), 101940 (11) |
| `T1535` Unused/Unsupported Cloud Regions | 101611 (10), 101612 (12) |
| `T1537` Transfer Data to Cloud Account | 101645 (10), 101927 (9), 101928 (4), 101930 (12), 101965 (10), 101968 (5) |
| `T1543.002` Create or Modify System Process: Systemd Service | 101756 (10) |
| `T1543.003` Create or Modify System Process: Windows Service | 101211 (10) |
| `T1547` Boot or Logon Autostart Execution | 101212 (9) |
| `T1548` Abuse Elevation Control Mechanism | 101752 (10) |
| `T1548.003` Abuse Elevation Control Mechanism: Sudo and Sudo Caching | 101214 (9), 101758 (12) |
| `T1550.001` Use Alternate Authentication Material: Application Access Token | 101531 (12), 101545 (12) |
| `T1552.001` Unsecured Credentials: Credentials In Files | 101111 (8) |
| `T1556` Modify Authentication Process | 101760 (10) |
| `T1556.003` Modify Authentication Process: Pluggable Authentication Modules | 101759 (12) |
| `T1556.006` Modify Authentication Process: Multi-Factor Authentication | 100526 (8), 101701 (14) |
| `T1556.009` Modify Authentication Process: Conditional Access Policies | 100525 (10) |
| `T1558.003` Steal or Forge Kerberos Tickets: Kerberoasting | 101304 (5) |
| `T1558.004` Steal or Forge Kerberos Tickets: AS-REP Roasting | 101305 (7) |
| `T1562` Impair Defenses | 101202 (14), 101504 (8), 101636 (12), 101945 (8), 101946 (8), 101947 (12), 101948 (13), 101951 (9) |
| `T1562.001` Impair Defenses: Disable or Modify Tools | 101209 (13), 101405 (10), 101406 (7), 101622 (12), 101623 (12), 101624 (12), 101625 (10), 101712 (15), 101720 (14), 101721 (14), 101722 (15), 101723 (14) |
| `T1562.002` Impair Defenses: Disable Windows Event Logging | 101301 (12) |
| `T1562.007` Impair Defenses: Disable or Modify Cloud Firewall | 101216 (14), 101505 (10), 101640 (8), 101641 (10), 101642 (8) |
| `T1562.008` Impair Defenses: Disable or Modify Cloud Logs | 100527 (14), 100528 (12), 101615 (12), 101620 (13), 101621 (10), 101644 (10), 101710 (15), 101711 (15), 101712 (15), 101715 (9) |
| `T1564.008` Hide Artifacts: Email Hiding Rules | 100510 (12), 100511 (8), 100536 (7), 101702 (14) |
| `T1565.001` Data Manipulation: Stored Data Manipulation | 101537 (13) |
| `T1567` Exfiltration Over Web Service | 100515 (7), 101532 (13), 101926 (11), 101948 (13), 101965 (10), 101966 (7), 101967 (10), 101972 (6), 102032 (12), 102033 (10), 102036 (7), 102200 (10), 102223 (8) |
| `T1567.002` Exfiltration Over Web Service: Exfiltration to Cloud Storage | 101132 (12) |
| `T1571` Non-Standard Port | 101800 (7), 101803 (12), 101805 (8), 101812 (12), 101818 (5) |
| `T1572` Protocol Tunneling | 101887 (6) |
| `T1584.002` Compromise Infrastructure: DNS Server | 101503 (5) |
| `T1590.002` ? | 101526 (8), 101528 (8) |
| `T1595` Active Scanning | 101513 (10), 101519 (8), 101522 (7), 101741 (11), 101742 (7), 101837 (10), 101862 (8), 101870 (12), 101884 (6), 101888 (10) |
| `T1595.002` Active Scanning: Vulnerability Scanning | 101740 (8), 101835 (6), 102007 (2), 102011 (8), 102012 (8), 102185 (3), 102186 (3), 102190 (8), 102193 (8) |
| `T1595.003` Active Scanning: Wordlist Scanning | 101516 (2), 101517 (10), 101836 (5), 101840 (7), 102013 (8), 102014 (3) |
| `T1599` Network Boundary Bridging | 101643 (8) |
| `T1609` Container Administration Command | 101850 (10), 101851 (6) |
| `T1610` Deploy Container | 101852 (8) |
