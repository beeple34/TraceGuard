# Repeatability of output and module snapshots

The dataset records stdout digests and observed DLL names for each version query. Grouping by executable SHA-256 yielded one stdout digest within each of the 435 builds across 24 repetitions. This includes tools that can emit empty stdout. All child exit codes were zero.

The collector polls mappings until the runtime and a minimum set of libraries are seen, the process exits, or the observation budget is reached. It counts each basename once per execution. Every final run recorded at least one DLL. The 125,987 observations do not constitute a complete load history. Scheduling can change which mappings become visible before collection stops.

Stable output does not establish a stable loader history. Interpret a missing library in a short snapshot cautiously. The paired output field is a reproducibility check only. [Downloadable records](fleet.jsonl) include the digests and per-run module sets.