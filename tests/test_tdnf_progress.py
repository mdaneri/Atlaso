"""Test tdnf progress behavior."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from scripts import run_tdnf_with_progress as progress

SCRIPT = Path("scripts/run_tdnf_with_progress.py").resolve()


@pytest.mark.parametrize(
    ("failure", "enabled", "retry_status", "expected_calls"),
    [
        ("Error: 404 when downloading https://example.test/dep.rpm.", True, 0, 4),
        ("Error: 404 when downloading https://example.test/dep.rpm.", True, 86, 4),
        ("Error: 404 when downloading https://example.test/dep.rpm.", False, 86, 1),
        ("Error: invalid RPM signature", True, 86, 1),
    ],
)
def test_online_rpm_404_refresh_retries_once(tmp_path, monkeypatch, failure, enabled, retry_status, expected_calls):
    """Refresh only an opted-in RPM download failure and retain a failed second attempt.

    Args:
        tmp_path: Isolated repository-cache path.
        monkeypatch: Substitute a transcript-producing package process.
        failure: First package transaction failure message.
        enabled: Whether metadata recovery was selected.
        retry_status: Status of the second install or of the first failure without retry.
        expected_calls: Number of package and metadata subprocesses.
    """
    install = ["tdnf", "-y", "install", "example"]
    calls = []

    def package_process(command, *, stdout, **_options):
        """Emit synthetic TDNF output for the requested operation.

        Args:
            command: Requested package or metadata command.
            stdout: Captured package transcript stream.
            **_options: Remaining subprocess settings supplied by the wrapper.
        """
        calls.append(command)
        status = (86 if len(calls) == 1 else retry_status) if command == install else 0
        if status:
            stdout.write(f"{failure}\n".encode())
            stdout.flush()
        return type("Process", (), {"wait": lambda _self, timeout: status})()

    monkeypatch.setattr(progress.subprocess, "Popen", package_process)
    assert progress.run(
        install, label="install", cache_dir=tmp_path, heartbeat_seconds=0.1,
        failure_tail_lines=10, retry_package_404=enabled,
    ) == retry_status
    assert len(calls) == expected_calls
    if expected_calls == 4:
        assert calls == [install, ["tdnf", "-y", "clean", "metadata"], ["tdnf", "-y", "makecache"], install]


def run_progress_wrapper(
    tmp_path: Path, child_source: str, *extra_args: str
) -> subprocess.CompletedProcess[str]:
    """Run progress wrapper.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
        child_source: Child source supplied to the test scenario.
        *extra_args: Additional positional arguments accepted by the callable.


    Returns:
        The run progress wrapper result.
    """
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "download.rpm").write_bytes(b"x" * 2048)
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--label",
            "Photon OS update",
            "--cache-dir",
            str(cache),
            "--heartbeat-seconds",
            "0.05",
            *extra_args,
            "--",
            sys.executable,
            "-c",
            child_source,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_progress_wrapper_emits_heartbeats_without_streaming_raw_output(tmp_path):
    """Verify that progress wrapper emits heartbeats without streaming raw output.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
    """
    result = run_progress_wrapper(
        tmp_path,
        "import time; print('raw transaction output', flush=True); time.sleep(0.14)",
    )

    assert result.returncode == 0
    assert "Photon OS update started" in result.stdout
    assert "Photon OS update still running" in result.stdout
    assert "TDNF cache 2.0 KiB" in result.stdout
    assert "Photon OS update completed" in result.stdout
    assert "raw transaction output" not in result.stdout
    assert result.stderr == ""


def test_progress_wrapper_replays_bounded_normalized_tail_on_failure(tmp_path):
    """Verify that progress wrapper replays bounded normalized tail on failure.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
    """
    result = run_progress_wrapper(
        tmp_path,
        "import sys; "
        "[sys.stdout.write(f'line-{index:03d}\\r') for index in range(205)]; "
        "sys.stdout.flush(); "
        "print('final failure', file=sys.stderr); "
        "raise SystemExit(7)",
        "--failure-tail-lines",
        "3",
    )

    assert result.returncode == 7
    assert "failed after" in result.stderr
    assert "exit status 7" in result.stderr
    assert "line-203" in result.stderr
    assert "line-204" in result.stderr
    assert "final failure" in result.stderr
    assert "line-202" not in result.stderr


def test_progress_wrapper_rejects_tdnf_error_with_zero_exit_status(tmp_path):
    """Treat a repository error reported with status zero as fatal.

    Args:
        tmp_path: Temporary cache root for the captured TDNF transcript.
    """

    result = run_progress_wrapper(
        tmp_path,
        "print(\"Error: Failed to synchronize cache for repo 'photon-updates'\"); "
        "print(\"Disabling Repo: 'photon-updates'\")",
    )

    assert result.returncode == 1
    assert "reported an error despite exit status 0" in result.stderr
    assert "Failed to synchronize cache" in result.stderr
    assert "Disabling Repo" in result.stderr


def test_reported_tdnf_failure_scans_large_transcripts_incrementally(
    tmp_path: Path, monkeypatch
) -> None:
    """Successful transcript scanning does not materialize the complete file.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
        monkeypatch: Pytest fixture used to reject whole-file byte reads.
    """

    transcript = tmp_path / "tdnf.log"
    transcript.write_text(("downloaded package\n" * 200_000) + "Error(1022): bad repo\n")

    def reject_read_bytes(_path: Path) -> bytes:
        """Reject whole-file reads from the transcript scanner.

        Args:
            _path: Path whose whole-file read must remain unused.

        Returns:
            This helper never returns.

        Raises:
            AssertionError: Always, because the scanner must iterate the file.
        """

        raise AssertionError("whole-file transcript read is forbidden")

    monkeypatch.setattr(Path, "read_bytes", reject_read_bytes)

    assert progress._reported_tdnf_failure(transcript)


def test_failure_tail_scans_large_transcripts_incrementally(
    tmp_path: Path, monkeypatch
) -> None:
    """Failure-tail replay retains only the requested final lines.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
        monkeypatch: Pytest fixture used to reject whole-file byte reads.
    """

    transcript = tmp_path / "tdnf.log"
    transcript.write_text(
        ("downloaded package\n" * 200_000)
        + "\x1b[31mError(1022): bad repo\x1b[0m\rDisabling Repo: photon-updates\n"
    )

    def reject_read_bytes(_path: Path) -> bytes:
        """Reject whole-file reads from failure-tail replay.

        Args:
            _path: Path whose whole-file read must remain unused.
        """

        raise AssertionError("whole-file transcript read is forbidden")

    monkeypatch.setattr(Path, "read_bytes", reject_read_bytes)

    assert progress._failure_tail(transcript, 2) == [
        "Error(1022): bad repo",
        "Disabling Repo: photon-updates",
    ]
