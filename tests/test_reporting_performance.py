"""Local reporting startup checks in fresh interpreters, independent of pytest imports."""

from __future__ import annotations

import json
import statistics
import subprocess
import sys
from typing import TYPE_CHECKING

import pytest


if TYPE_CHECKING:
    from pathlib import Path


_PROBE = """
import json, sys, time

operation, directory = sys.argv[1:]
start = time.perf_counter()
blocked = {"agents", "litellm", "openai", "strix.interface.main", "strix.interface.viewer.server"}
if operation == "notification":
    from pathlib import Path
    from strix.interface import update_check
    blocked.update({"requests","jinja2","strix.config","strix.skills"})
    update_check._CACHE_PATH=Path(directory)/"update-check.json"
    update_check._CACHE_PATH.write_text('{"latest_version":"9.9.9"}',encoding="utf-8")
    assert update_check._cache("status",current="1.0",respect_skip=True)["available"]=="9.9.9"
elif operation == "ticket":
    blocked.update({"requests", "reportlab", "pypdf"})
    sys.argv = ["strix", "ticket", "github", directory, "sample", "--repo", "example/demo"]
    from strix.interface.entrypoint import main
    try:
        main()
    except SystemExit as exc:
        if exc.code != 0:
            raise
    else:
        raise RuntimeError("Preview failed to exit")
elif operation == "writer":
    from pathlib import Path
    from strix.report.writer import publish_run
    blocked.update({"strix.report.state", "pygments", "reportlab", "pypdf"})
    root = Path(directory)
    records = json.loads((root / "vulnerabilities.json").read_bytes())
    assert publish_run(root, {}, records, set()) == []
    assert json.loads((root / "findings.sarif").read_bytes())["version"] == "2.1.0"
else:
    from strix.interface.viewer.native import executable, run_native
    blocked.update({"requests", "reportlab", "pypdf"})
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    assert binary
    args = [str(binary), "pdf", directory, "--password-stdin", "-o", "-"]
    pdf = run_native(args, b"fixture-password")
    assert pdf.startswith(b"%PDF-") and b"/Encrypt" in pdf
elapsed = time.perf_counter() - start
unexpected = blocked.intersection(sys.modules)
if unexpected:
    raise RuntimeError(f"Unexpected imports: {sorted(unexpected)}")
if sys.platform == "win32":
    import ctypes as c
    from ctypes import wintypes as w
    class Counters(c.Structure):
        _fields_ = [("cb",w.DWORD), ("faults",w.DWORD), ("peak",c.c_size_t),
                    ("remaining",c.c_size_t*7)]
    kernel=c.WinDLL("kernel32",use_last_error=True)
    kernel.GetCurrentProcess.restype=w.HANDLE
    memory=c.WinDLL("psapi",use_last_error=True).GetProcessMemoryInfo
    memory.argtypes=[w.HANDLE,c.POINTER(Counters),w.DWORD]
    memory.restype=w.BOOL
    info=Counters(c.sizeof(Counters))
    if not memory(kernel.GetCurrentProcess(),c.byref(info),info.cb):
        raise c.WinError(c.get_last_error())
    peak=info.peak/2**20
elif sys.platform=="darwin":
    import resource
    peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/2**20
else:
    with open("/proc/self/status") as status:
        peak = next(int(line.split()[1]) for line in status if line.startswith("VmHWM:"))/1024
print(json.dumps([elapsed, peak]))
"""


@pytest.mark.skipif(
    sys.platform not in {"linux", "win32", "darwin"}, reason="Requires process high-water RSS"
)
@pytest.mark.parametrize(
    ("operation", "seconds", "mib"),
    [("notification", 1.0, 64), ("ticket", 1.0, 64), ("pdf", 3.0, 150), ("writer", 3.0, 64)],
)
def test_local_reporting_budget(tmp_path: Path, operation: str, seconds: float, mib: int) -> None:
    """Allow CI headroom while catching accidental model client or viewer imports."""
    (tmp_path / "run.json").write_text('{"run_name":"example"}', encoding="utf-8")
    (tmp_path / "vulnerabilities.json").write_text(
        '[{"id":"sample","title":"Example","severity":"low"}]', encoding="utf-8"
    )
    samples = []
    for _ in range(3):
        result = subprocess.run(  # noqa: S603 - fixed local probe with a temporary fixture
            [sys.executable, "-c", _PROBE, operation, str(tmp_path)],
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        if operation == "ticket":
            assert json.loads(result.stdout.rsplit("\n", 2)[0])["payload"]["title"] == "Example"
        samples.append(json.loads(result.stdout.splitlines()[-1]))
    elapsed = statistics.median(s[0] for s in samples)
    peak = statistics.median(s[1] for s in samples)
    print(f"{operation} median {elapsed:.3f}s, {peak:.1f} MiB")  # noqa: T201
    assert elapsed < seconds, samples
    assert peak < mib, samples
