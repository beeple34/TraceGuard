# Timing short Windows programs during collection

The 10,440 version queries used a pool of five workers. Wall time began just before process creation and ended after collecting the exit status, output and resource counters. GetProcessTimes supplied kernel plus user time. GetProcessMemoryInfo supplied peak working set. Sixteen hundred and seventy-six runs recorded zero CPU time at the available timer granularity.

Median wall time was 269.069 ms. Median CPU time was 15.625 ms and median peak working set was 7,901,184 bytes. The 95th percentile of wall time was approximately 578 ms using the exclusive quantile estimator. The first two rounds and subsequent 22 rounds were separated by a collection interruption. No incomplete round entered the archive.

A version query includes startup and shutdown. Scheduler contention, instrumentation and file caches affect elapsed time. The reported medians describe this machine under this workload. They cannot establish an application startup regression. Use the performance view to compare builds, then repeat under controlled load before attributing a change. See [protocol](../STUDIO.md).