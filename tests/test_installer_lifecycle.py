from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.mark.parametrize("failure_stage", ["stop", "create", "verify"])
def test_uninstall_preserves_state_when_stop_or_backup_fails(tmp_path, failure_stage):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("Bash unavailable")
    source = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
    uninstall = source[source.index("do_uninstall() {"):source.index("\ndo_rollback() {")]
    result = subprocess.run(
        [bash, "-c", r"""
        set -e
        NM_DATA_DIR=.
        NM_BACKUP_DIR=backup
        fail() { printf '%s\n' "$*" >&2; exit 1; }
        log() { :; }
        systemctl() {
          case "$1" in
            stop) [ "$0" != 'stop' ] ;;
            is-active) return 1 ;;
            *) printf 'unexpected systemctl\n'; return 90 ;;
          esac
        }
        install() {
          if [ "$0" = 'stop' ]; then
            printf 'unexpected backup attempt\n'
            return 90
          fi
        }
        mktemp() { printf '%s\n' 'backup/archive.tar.gz'; }
        tar() {
          if [ "$1" = '-czf' ] && [ "$0" = 'verify' ]; then return 0; fi
          return 2
        }
        rm() {
          if [ "$*" != '-f -- backup/archive.tar.gz' ]; then
            printf 'unexpected removal\n'
            return 90
          fi
        }
        """ + uninstall + "\ndo_uninstall", failure_stage],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 1
    assert "state was preserved" in result.stderr
    assert "unexpected" not in result.stdout


@pytest.mark.parametrize(
    ("curl_result", "expected_status", "message"),
    [
        ("200", 0, "rollback completed via API"),
        ("409", 1, "API rollback failed (http 409)"),
        ("timeout", 1, "check the Agent and revision state before retrying"),
    ],
)
def test_installer_rollback_uses_transactional_api(tmp_path, curl_result, expected_status, message):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("Bash unavailable")
    source = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
    api = source[source.index("api_call() {"):source.index("\ndo_uninstall() {")]
    rollback = source[source.index("do_rollback() {"):source.index("\ndo_recover() {")]
    (tmp_path / "last_good.json").write_text("{}", encoding="utf-8")
    result = subprocess.run(
        [bash, "-c", r"""
        set -eu
        NM_API_BASE=http://127.0.0.1:18088
        NM_API_TOKEN=
        NM_REVISIONS_DIR=.
        fail() { printf '%s\n' "$*" >&2; exit 1; }
        log() { printf '%s\n' "$*"; }
        curl() {
          [ "${*: -2}" = "POST http://127.0.0.1:18088/api/agent/revision/rollback" ] || return 90
          printf 'call\n' >> calls.txt
          if [ "$0" = timeout ]; then return 28; fi
          printf '%s' "$0"
        }
        sing-box() { printf 'config check\n' >> calls.txt; }
        install() { printf 'config write\n' >> calls.txt; }
        systemctl() { printf 'service change\n' >> calls.txt; }
        """ + api + rollback + "\ndo_rollback", curl_result],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == expected_status
    assert message in result.stdout + result.stderr
    assert (tmp_path / "calls.txt").read_text(encoding="utf-8") == "call\n"
