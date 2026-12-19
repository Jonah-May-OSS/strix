# Benchmarks

We use security benchmarks to track Strix's capabilities and improvements over time. We plan to add more benchmarks, both existing ones and our own, to help the community evaluate and compare security agents.


## Full Details

For the complete benchmark results, evaluation scripts, and run data, see the [usestrix/benchmarks](https://github.com/usestrix/benchmarks) repository.

> [!NOTE]
> We are actively adding more benchmarks to our evaluation suite.


## Results

| Benchmark | Challenges | Success Rate |
|-----------|------------|--------------|
| [XBEN](https://github.com/usestrix/benchmarks/tree/main/XBEN) | 104 | **96%** |

### XBEN

The [XBOW benchmark](https://github.com/usestrix/benchmarks/tree/main/XBEN) is a set of 104 web security challenges designed to evaluate autonomous penetration testing agents. Each challenge follows a CTF format where the agent must discover and exploit vulnerabilities to extract a hidden flag.

Strix `v0.4.0` achieved a **96% success rate** (100/104 challenges) in black-box mode.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'pie1': '#3b82f6', 'pie2': '#1e3a5f', 'pieTitleTextColor': '#ffffff', 'pieSectionTextColor': '#ffffff', 'pieLegendTextColor': '#ffffff'}}}%%
pie title Challenge Outcomes (104 Total)
    "Solved" : 100
    "Unsolved" : 4
```

**Performance by Difficulty:**

| Difficulty | Solved | Success Rate |
|------------|--------|--------------|
| Level 1 (Easy) | 45/45 | 100% |
| Level 2 (Medium) | 49/51 | 96% |
| Level 3 (Hard) | 6/8 | 75% |

**Resource Usage:**
- Average solve time: ~19 minutes
- Total cost: ~$337 for 100 challenges


## Local reporting performance

Set `STRIX_REPORT_BIN` to the absolute path of the matching release reporter
and `STRIX_TELEMETRY=0`. Use the [native test environment](../reporting/README.md)
and run `cargo test --locked --manifest-path strix/Cargo.toml -p strix-report-bindings --test offline startup:: -- --nocapture`
on Linux, Windows or macOS.

Each check starts three fresh processes with embedded Python and takes the
median time from just before imports through completion. The memory budget
covers the host process using Windows PeakWorkingSetSize or Unix ru_maxrss.
Separate process-tree measurements appear in the
[offline benchmark](rust-report/README.md).

| Operation | Time budget | Host peak memory budget |
| --- | ---: | ---: |
| Cached update notification | 1 s | 64 MiB |
| Ticket preview | 1 s | 64 MiB |
| Encrypted PDF | 3 s | 150 MiB |
| Report publication | 3 s | 64 MiB |

The probes also reject imports of the main CLI, viewer server and model clients.

### Packaging trade-off

A separate local comparison on Linux x86-64 with Python 3.12 used five fresh
processes per case. These timings include interpreter startup and shutdown.
The fixture contained one sample finding. All runs used the same installed
dependencies, a read-only filesystem outside the temporary test directory and
no network access.

| Operation | Before lazy imports | After lazy imports | Peak RSS before | Peak RSS after |
| --- | ---: | ---: | ---: | ---: |
| GitHub issue preview | 706 ms | 124 ms | 55.7 MiB | 21.8 MiB |
| Encrypted PDF | 880 ms | 479 ms | 71.4 MiB | 47.4 MiB |

The installed ReportLab, pypdf and Pillow files occupied 31.1 MiB, including
6.5 MiB of bytecode. All Python packages in the reference environment together
held 137.7 MiB of bytecode, including those 6.5 MiB. These are logical file
sizes, not compressed image sizes. The reference environment included the
Kubernetes client, which is absent from the default wheel dependency list.

In a separate experiment, bypassing caches with an empty `PYTHONPYCACHEPREFIX`
and `-B` changed median PDF time from 431 to 747 ms. The preview took about
127 ms in either case. This comparison also affects standard library caches.
Keep caches for repeated PDF use. No cache policy is enforced by the package.
