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
UNIX_ROOT_WRAPPER = FERRISPECTOR / "installers" / "unix" / "rabbitdlp-setup-root.sh"


def extract_shell_function(source: str, name: str, next_function_or_marker: str) -> str:
    match = re.search(
        rf"(?ms)^{re.escape(name)}\(\) \{{[^\n]*\n(.*?)^{re.escape(next_function_or_marker)}",
        source,
    )
    if not match:
        raise AssertionError(f"could not extract {name}() from {UNIX}")
    return name + "() {\n" + match.group(1).rsplit("}", 1)[0] + "}\n"


class InstallerStaticRegressionTests(unittest.TestCase):
    def test_macos_wazuh_pkg_requires_the_wazuh_developer_team(self):
        script = UNIX.read_text(encoding="utf-8")
        self.assertIn("(KLZK8P68R5)", script)
        self.assertNotIn("grep -q 'Wazuh'", script)

    def test_windows_agent_starts_under_the_default_execution_policy(self):
        # Windows trae «Restricted» por defecto: sin -ExecutionPolicy la tarea nunca arranca.
        for path in (WINDOWS, FERRISPECTOR / "ferrispector.ps1"):
            content = path.read_text(encoding="utf-8-sig")
            for line in content.splitlines():
                if "-NonInteractive" in line and ("-Mode Watch" in line or "-Mode Check" in line):
                    self.assertIn("-ExecutionPolicy RemoteSigned", line)
        self.assertNotIn("PendingFileRenameOperations", WINDOWS.read_text(encoding="utf-8-sig"))

    def test_unix_root_setup_keeps_prior_logs_with_bounded_rotation(self):
        script = UNIX_ROOT_WRAPPER.read_text(encoding="utf-8")
        self.assertIn(': >> "$LOG"', script)
        self.assertIn("4194304", script)

    def test_ossec_conf_is_replaced_atomically(self):
        script = UNIX.read_text(encoding="utf-8")
        self.assertEqual(2, script.count('path.name+".b89-new"'))
        self.assertNotIn("path.write_text(", script)


@unittest.skipUnless(shutil.which("sh") and shutil.which("gpg") and shutil.which("awk"), "requires sh, awk and gpg")
class WazuhKeyTests(unittest.TestCase):
    def test_an_untrusted_or_empty_key_is_refused(self):
        source = UNIX.read_text(encoding="utf-8")
        function = extract_shell_function(source, "wazuh_key_is_trusted", "install_wazuh_agent() {")
        with tempfile.TemporaryDirectory() as temporary:
            key = pathlib.Path(temporary) / "key"
            key.write_text("not a key", encoding="utf-8")
            result = subprocess.run(["sh", "-c", f"WAZUH_KEY_FINGERPRINT=0\n{function}\nwazuh_key_is_trusted \"$1\"", "sh", key.as_posix()],
                                    capture_output=True, check=False, timeout=30)
            self.assertNotEqual(0, result.returncode)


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


if __name__ == "__main__":
    unittest.main()
