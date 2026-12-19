# TraceGuard 3.1 for Windows x64

This local release candidate includes an English-language desktop workspace, a CLI, eight technical articles, an offline plugin worker and three dataset verification scripts. See [the Studio guide](STUDIO.md).

- TraceGuard-3.1-win-x64.zip includes the WPF and WebView2 host, the classic viewer, analysis libraries, benign fixtures, articles and verification scripts. Extract the entire folder to a writable directory. Use x64 CPython 3.12 on PATH, .NET Framework 4.8 and the x64 WebView2 Runtime.
- TraceGuard-3.1-source.zip includes the build scripts, pinned inputs, sources and tests.
- SHA256SUMS-3.1.txt lists both archive digests. Check with `Get-FileHash -Algorithm SHA256` before extracting. The desktop binaries are unsigned.

Start with **New analysis** → **Sysmon demo**. Run the Sigma example on the resulting timeline. Under **Experiments**, run the separate native experiment and open **Metrics**. See [README](README.md) for reproduction and [SECURITY](SECURITY.md) for handling private data.

The release covers offline Windows event analysis, PE metadata and a constrained local rule workflow.

Results are limited to the documented fixtures and deployments. The two Coreutils articles share one measurement series. Review third-party license files and distribution rights before public distribution.
