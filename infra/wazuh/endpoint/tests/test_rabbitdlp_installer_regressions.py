"""Focused installer regressions. POSIX lifecycle cases use temporary paths and stub services."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

FERRISPECTOR = pathlib.Path(__file__).resolve().parents[1] / "ferrispector"
UNIX = FERRISPECTOR / "install-unix-endpoint.sh"
WINDOWS = FERRISPECTOR / "install-windows-endpoint.ps1"
MACOS_POSTINSTALL = FERRISPECTOR / "installers" / "macos" / "postinstall"
UNIX_ROOT_WRAPPER = FERRISPECTOR / "installers" / "unix" / "rabbitdlp-setup-root.sh"


def extract_shell_function(source: str, name: str, next_function_or_marker: str) -> str:
    match = re.search(
        rf"(?ms)^{re.escape(name)}\(\) \{{\n(.*?)^{re.escape(next_function_or_marker)}",
        source,
    )
    if not match:
        raise AssertionError(f"could not extract {name}() from {UNIX}")
    return name + "() {\n" + match.group(1).rsplit("}", 1)[0] + "}\n"


class InstallerStaticRegressionTests(unittest.TestCase):
    def test_macos_manual_pkg_flow_is_reachable(self):
        script = MACOS_POSTINSTALL.read_text(encoding="utf-8")
        manual = script.index("# Un paquete sin autorización de un solo uso continúa por el asistente manual.")
        manual_entry = script[manual:script.index("SCOPE=fixed-volumes", manual)]
        self.assertNotIn("say_error", manual_entry)
        self.assertIn("ask_text 'URL HTTPS de la consola B89", script[manual:])
        self.assertIn("SCOPE=folders", script[manual:])
        self.assertIn("'Elegir carpetas' 'Discos locales fijos'", script[manual:])

    def test_macos_wazuh_pkg_requires_trusted_wazuh_developer_id(self):
        script = UNIX.read_text(encoding="utf-8")
        self.assertIn("signed by a developer certificate issued by Apple for distribution", script)
        self.assertIn("(KLZK8P68R5)", script)
        self.assertNotIn("pkgutil --check-signature \"$pkg\" | grep -q 'Wazuh'", script)

    def test_unix_checks_wazuh_network_before_transaction_mutations(self):
        script = UNIX.read_text(encoding="utf-8")
        check = script.index("check_wazuh_manager_reachability \"$manager_addr\"")
        transaction = script.index("if begin_transaction; then :; else")
        install = script.index("install_wazuh_agent \"$WAZUH_FILE\"")
        self.assertLess(check, transaction)
        self.assertLess(transaction, install)
        self.assertIn("socket.create_connection((host, port), timeout=5)", script)

    def test_unix_rollback_tracks_and_removes_owned_wazuh_repo_files(self):
        script = UNIX.read_text(encoding="utf-8")
        self.assertIn("cleanup_wazuh_repository || rollback_failed=true", script)
        self.assertIn('rm -f -- "$WAZUH_REPO_FILE"', script)
        self.assertIn('rm -f -- "$WAZUH_KEY_FILE"', script)
        self.assertIn('if wazuh_package_present; then', script)
        self.assertIn("systemctl disable b89-ferrispector.service", script)

    def test_linux_rollback_removes_only_its_systemd_enable_link(self):
        script = UNIX.read_text(encoding="utf-8")
        self.assertIn("remove_service_enable_link \"$wants\"", script)

    def test_windows_installer_entrypoints_do_not_override_execution_policy(self):
        for path in (
            WINDOWS,
            FERRISPECTOR / "ferrispector.ps1",
            FERRISPECTOR / "diagnose-windows-endpoint.ps1",
            FERRISPECTOR / "remove-windows-endpoint.ps1",
            FERRISPECTOR / "deployment" / "silent-install-windows.ps1",
            FERRISPECTOR / "rabbitdlp-setup.iss",
            FERRISPECTOR / "README.md",
        ):
            content = path.read_text(encoding="utf-8-sig")
            self.assertNotRegex(content, r"(?i)-ExecutionPolicy\s+(Bypass|RemoteSigned)")

    def test_unix_uninstall_message_matches_wazuh_default(self):
        script = UNIX.read_text(encoding="utf-8")
        self.assertIn("Se conservó el agente Wazuh.", script)
        self.assertIn("Se quitó el agente Wazuh porque se solicitó explícitamente.", script)

    def test_unix_root_setup_keeps_prior_logs_with_bounded_rotation(self):
        script = UNIX_ROOT_WRAPPER.read_text(encoding="utf-8")
        self.assertIn(': >> "$LOG"', script)
        self.assertIn("4194304", script)
        self.assertIn('chmod 0600 "$LOG.1"', script)

    def test_unix_uninstaller_is_created_inside_the_install_transaction(self):
        installer = UNIX.read_text(encoding="utf-8")
        wrapper = UNIX_ROOT_WRAPPER.read_text(encoding="utf-8")
        self.assertIn('install -m 0755 "$SCRIPT_DIR/install-unix-endpoint.sh" "$DEST/install-unix-endpoint.sh"', installer)
        self.assertIn('mv -f "$uninstall_tmp" "$DEST/uninstall.sh"', installer)
        self.assertNotIn('install -m 0755 "$PAYLOAD_DIR/install-unix-endpoint.sh"', wrapper)


@unittest.skipUnless(os.name == "nt", "requires Windows PowerShell; executed on Windows CI")
class WindowsInstallerRegressionTests(unittest.TestCase):
    def test_installer_parses_and_rollback_steps_continue_after_failure(self):
        executables = [path for path in (shutil.which("powershell.exe"), shutil.which("pwsh.exe")) if path]
        self.assertTrue(executables, "Windows CI must have Windows PowerShell")
        powershell_sources = (
            WINDOWS,
            FERRISPECTOR / "ferrispector.ps1",
            FERRISPECTOR / "diagnose-windows-endpoint.ps1",
            FERRISPECTOR / "remove-windows-endpoint.ps1",
        )
        for executable in executables:
            for source_path in powershell_sources:
                command = f"""
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{source_path}', [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}
$function = $ast.Find({{ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-RabbitDlpRollbackStep' }}, $true)
$aclFunction = $ast.Find({{ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-PrivateAcl' }}, $true)
if ('{source_path}' -eq '{WINDOWS}') {{
  if (-not $function -or -not $aclFunction) {{ throw 'rollback/ACL helper missing' }}
  Invoke-Expression $function.Extent.Text
  Invoke-Expression $aclFunction.Extent.Text
  function Get-Item {{
  param($LiteralPath, [switch]$Force)
  $item = [pscustomobject]@{{ PSIsContainer = $false }}
  $item | Add-Member ScriptMethod SetAccessControl {{ param($acl) throw 'injected ACL denied' }}
  return $item
  }}
$failures = [Collections.Generic.List[string]]::new()
$state = @{{ secondRan = $false }}
$first = Invoke-RabbitDlpRollbackStep 'ACL denied' {{ Set-PrivateAcl -Path 'C:\\mock\\secret' }} $failures
$second = Invoke-RabbitDlpRollbackStep 'follow-up step' {{ $state.secondRan = $true }} $failures
if ($first -or -not $second -or -not $state.secondRan -or $failures.Count -ne 1 -or $failures[0] -notmatch 'ACL denied: Windows no pudo restringir') {{ throw 'rollback did not continue and report the ACL failure' }}
}}
Write-Output 'PowerShell parser: PASS'
"""
                result = subprocess.run(
                    [executable, "-NoProfile", "-NonInteractive", "-Command", command],
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertIn("parser: PASS", result.stdout)


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "requires a POSIX shell; executed on Linux/macOS CI")
class UnixRollbackSimulationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = UNIX.read_text(encoding="utf-8")
        self.cleanup_repo = extract_shell_function(self.source, "cleanup_wazuh_repository", "remove_localfile() {")
        match = re.search(r"(?ms)^finish_transaction\(\) \{\n(.*?)^\}\n\n# Actualización:", self.source)
        self.assertIsNotNone(match, "finish_transaction() not found")
        self.finish_transaction = "finish_transaction() {\n" + match.group(1) + "}\n"

    def run_shell(self, script: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["sh", "-c", script], text=True, capture_output=True, check=False, timeout=15)

    def test_failed_new_install_removes_partial_release_and_owned_repository(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            dest, data, backup = root / "release", root / "data", root / "backup"
            repo, key = root / "wazuh.repo", root / "wazuh.key"
            dest.mkdir(); data.mkdir(); backup.mkdir()
            repo.write_text("owned repo", encoding="utf-8"); key.write_text("owned key", encoding="utf-8")
            script = f"""
set -eu
            OS=linux ACTION=install INSTALL_TRANSACTION=true INSTALL_COMMITTED=false CURRENT_STAGE=configure-wazuh
INSTALL_BACKUP={str(backup)!r} DEST={str(dest)!r} DATA={str(data)!r}
DEST_CREATED=true DATA_CREATED=true UNIT_CREATED=false DROPIN_CREATED=false DIAGNOSTIC_CREATED=false
WAZUH_CONFIG_CHANGED=false WAZUH_CONFIG_WAS_PRESENT=false WAZUH_INSTALL_ATTEMPTED=false
WAZUH_INSTALLED_NOW=false WAZUH_REPO_CREATED=true WAZUH_KEY_CREATED=true
WAZUH_REPO_FILE={str(repo)!r} WAZUH_KEY_FILE={str(key)!r} B89_ENROLLMENT_POSSIBLE=false
DIAG_DESKTOP={str(root / 'diag.desktop')!r} DIAG_APP={str(root / 'diag.app')!r}
wazuh_package_present() {{ return 1; }}
stop_service_checked() {{ return 0; }}
systemctl() {{ if [ "$1" = show ]; then printf 'ActiveState=inactive'; fi; return 0; }}
log_stage() {{ CURRENT_STAGE=$1; }}
{self.cleanup_repo}
{self.finish_transaction}
finish_transaction 1
"""
            result = self.run_shell(script)
            self.assertEqual(40, result.returncode, result.stderr)
            self.assertFalse(dest.exists(), result.stderr)
            self.assertFalse(data.exists(), result.stderr)
            self.assertFalse(repo.exists(), result.stderr)
            self.assertFalse(key.exists(), result.stderr)
            self.assertFalse(backup.exists(), result.stderr)

    def test_failed_upgrade_restores_previous_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            dest, backup = root / "release", root / "backup"
            (dest / "bin").mkdir(parents=True); (backup / "release").mkdir(parents=True)
            (dest / "bin" / "version").write_text("new", encoding="utf-8")
            (backup / "release" / "bin").mkdir()
            (backup / "release" / "bin" / "version").write_text("old", encoding="utf-8")
            script = f"""
set -eu
OS=linux ACTION=upgrade INSTALL_TRANSACTION=true INSTALL_COMMITTED=false CURRENT_STAGE=start-service
INSTALL_BACKUP={str(backup)!r} DEST={str(dest)!r} DATA={str(root / 'data')!r}
DROPIN_CREATED=false SERVICE_WAS_ACTIVE=false
stop_service_checked() {{ return 0; }}
systemctl() {{ if [ "$1" = show ]; then printf 'ActiveState=inactive'; fi; return 0; }}
log_stage() {{ CURRENT_STAGE=$1; }}
verify_service() {{ return 0; }}
resume_service() {{ return 0; }}
{self.finish_transaction}
finish_transaction 1
"""
            result = self.run_shell(script)
            self.assertEqual(50, result.returncode, result.stderr)
            self.assertEqual("old", (dest / "bin" / "version").read_text(encoding="utf-8"))
            self.assertFalse(backup.exists(), result.stderr)

    def test_failed_upgrade_restore_keeps_recovery_backup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            dest, backup = root / "release", root / "backup"
            dest.mkdir(); (backup / "release").mkdir(parents=True)
            (backup / "release" / "version").write_text("old", encoding="utf-8")
            script = f"""
set -eu
OS=linux ACTION=upgrade INSTALL_TRANSACTION=true INSTALL_COMMITTED=false CURRENT_STAGE=start-service
INSTALL_BACKUP={str(backup)!r} DEST={str(dest)!r} DATA={str(root / 'data')!r}
DROPIN_CREATED=false SERVICE_WAS_ACTIVE=false
stop_service_checked() {{ return 0; }}
systemctl() {{ if [ "$1" = show ]; then printf 'ActiveState=inactive'; fi; return 0; }}
log_stage() {{ CURRENT_STAGE=$1; }}
cp() {{ return 1; }}
{self.finish_transaction}
finish_transaction 1
"""
            result = self.run_shell(script)
            self.assertEqual(70, result.returncode, result.stderr)
            self.assertTrue(backup.exists(), result.stderr)
            self.assertIn(str(backup), result.stderr)

    def test_linux_rollback_removes_only_its_enable_symlink(self):
        function = extract_shell_function(self.source, "remove_service_enable_link", "resume_service() {")
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            link = root / "b89-ferrispector.service"
            link.symlink_to("../b89-ferrispector.service")
            unexpected = root / "unexpected.service"
            unexpected.symlink_to("unrelated.service")
            script = f"""
set -eu
{function}
remove_service_enable_link {str(link)!r}
[ ! -e {str(link)!r} ]
if remove_service_enable_link {str(unexpected)!r}; then exit 1; fi
[ -L {str(unexpected)!r} ]
"""
            result = self.run_shell(script)
            self.assertEqual(0, result.returncode, result.stderr)


if __name__ == "__main__":
    unittest.main()
