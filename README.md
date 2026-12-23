# TraceGuard

**Investigate DLL loads and application crashes on Windows x64.** TraceGuard brings PE imports, Sysmon events and crash dumps into one local workspace. Compare two builds to see which modules changed, then save the evidence behind your findings.

[**Download for Windows x64**](https://github.com/beeple34/TraceGuard/releases/download/v3.1.0/TraceGuard-3.1-win-x64.zip) · [Release notes and checksums](https://github.com/beeple34/TraceGuard/releases/tag/v3.1.0) · [User guide](STUDIO.md) · [Research](#research) · [Build from source](#build-from-source)

![TraceGuard research overview showing median run times across 435 MSYS2 builds](docs/overview.png)

## Run TraceGuard 3.1

The Windows archive includes the compiled desktop apps and native test programs. You need **64-bit CPython 3.12** on `PATH`, **.NET Framework 4.8** and the **x64 WebView2 Runtime**. The executables are unsigned.

1. Download the Windows ZIP and [SHA256SUMS-3.1.txt](https://github.com/beeple34/TraceGuard/releases/download/v3.1.0/SHA256SUMS-3.1.txt). In PowerShell, run `Get-FileHash .\TraceGuard-3.1-win-x64.zip -Algorithm SHA256` and compare the result with the Windows entry.
2. Extract the **entire archive** to a writable folder and open `TraceGuard\TraceGuard.exe`. Keep the files together.
3. Choose **New analysis → Sysmon demo**. Press **Play** to step through the sample log, then expand **Process tree and DLL history** to see which process loaded each library.

For stack frames with source lines, install the x64 Debugging Tools for Windows and provide matching symbols. Public symbol lookup is off by default. [Follow the sample crash](research/CRASH.md).

<details>
<summary>View the Sysmon demo timeline</summary>

![The demo process loads feature.dll before starting a worker. The event inspector shows the selected process start.](docs/sysmon.png)

</details>

## Investigate a change

| Question | Where to start |
| --- | --- |
| What changed between two releases? | **PE explorer** compares AMD64 files, including imports, exports, section hashes and signature information. |
| When did the DLL load? | **Sysmon events** reads XML or EVTX. Replay events and compare them with a reviewed baseline for the same deployment. |
| Where did the application fail? | **Crash analysis** groups recurring failures and shows the exception, registers, threads and loaded modules. |
| Can I reproduce the alert? | **Experiments** runs the bundled test programs. **Rules** lets you try a supported Sigma rule on the timeline or a YARA rule against a local file. |
| How do I share the findings? | **Notebook** links notes and snapshots to reports. Export Markdown or HTML after reviewing the data for sensitive details. |

TraceGuard works with saved evidence and its own test programs. It does not attach to running applications or install a monitoring service. See [data handling and limitations](SECURITY.md) before sharing reports.

## Research

### How often does a routine update trigger an alert?

A DLL can keep its filename while its contents change. We compared three checks across two Windows deployments of 31 GNU Coreutils tools. Of **1,054 launches**, 124 were used for calibration and 930 for evaluation. Each evaluation run contributed three expected DLL observations.

| Check | False alerts out of 2,790 | False-positive rate |
| --- | ---: | ---: |
| DLL name in the executable’s direct imports | 900 | 32.26% |
| Name and hash from the first deployment | 465 | 16.67% |
| Name and hash reviewed for each deployment | 0 | 0.00% |

All 900 alerts from the first check involved `msys-iconv-2.dll`. Only one of the 31 tools listed it as a direct import. These were repeated runs of known builds with expected loads only. The results measure false alerts in this sample and cannot establish how reliably a check detects unwanted loads.

[Experiment design](research/UPDATE-DRIFT.md) · [Results and limitations](research/FALSE-POSITIVES.md) · [Recorded observations](research/series.jsonl)

### Other experiments

- [Controlled DLL changes](RESEARCH.md) — 24 launches with labeled changes. All three checks flagged the 18 deliberately introduced deviations, with different false-alert counts.
- [MSYS2 build profiles](research/FAMILIES.md) — 10,440 version queries across 435 builds. Explore [timing](research/TIMING.md) and [program output](research/OUTPUTS.md) separately from the Coreutils study.

Run these checks from the extracted `TraceGuard` folder. They read the included datasets without launching the measured utilities.

```powershell
python -I scripts/research.py
python -I scripts/verify_series.py
python -I -S scripts/verify_fleet.py
```

## Architecture

```mermaid
flowchart LR
    UI["Windows desktop<br/>WPF + WebView2"] <-->|"JSON over stdio"| CLI["Python CLI<br/>traceguard.py"]
    CLI --> Engine["Analysis engine"]
    Files["PE files, dumps<br/>Sysmon logs"] --> Engine
    Lab["C++ test programs"] --> Engine
    CLI <--> DB[("Local SQLite<br/>workspace")]
    CLI --> Reports["Reports and notes"]
```

The desktop launches a short-lived Python process for each command. The [engine](engine/) handles analysis, the [native fixtures](native/) produce controlled test data, and the [plugin SDK](sdk/README.md) exposes a limited expression language.


## Build from source

Tested with Windows 11 build 26300, MSVC 19.52.37029, Windows SDK 10.0.26100.0, Visual Studio 18 2026 Community, CMake 4.4.4, .NET Framework compiler 14.8.10001.0, Python 3.12.10 and SQLite 3.49.1. Install the Visual Studio C++ desktop workload and use a Python environment containing the pinned dependency. The build uses the Windows Framework64 C# compiler and WPF assemblies. It does not require the separate dotnet SDK.

From the extracted source directory, in PowerShell with Python 3.12 available, run the following. The environment is inside the project. Keep its Scripts directory on PATH when using this environment.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
.\build.ps1
.\TraceGuard.exe
```

If pefile 2024.8.26 is already installed in the selected interpreter, start at the build command. Close the app before replacing its executable. First build requires access to NuGet and PyPI for the WebView2 SDK and wheels pinned in analysis.lock. The build generates the lab artifacts, their SHA-256 manifest and a private copy of the dependency under `build`. Different toolchains can produce different DLL hashes.

Run `python -I scripts/package.py` to create the Windows ZIP, source ZIP and SHA-256 manifest in `dist/`.

## CLI and verification

The unittest command requires the source distribution and a completed build. The other commands work in the Windows bundle.

```powershell
python -I traceguard.py study --repeats 3
python -I traceguard.py demo
python -I traceguard.py logs fixtures\reference.xml fixtures\observed.xml
python -I traceguard.py pe build\lab\probe1.exe build\lab\probe2.exe
python -I traceguard.py list
python -I -m unittest discover -s tests -v
python -I scripts\research.py
```

The study saves the report and prints JSON. To export or inspect the latest study, use the commands below.

```powershell
$history = python -I traceguard.py list | ConvertFrom-Json
$study = $history.items | Where-Object kind -eq Study | Select-Object -First 1
python -I traceguard.py open --id $study.id
$export = python -I traceguard.py export --id $study.id | ConvertFrom-Json
python -I scripts\research.py --report (Join-Path $export.directory 'report.json') --folder (Join-Path $export.directory 'dataset')
$test = Start-Process .\TraceGuard.exe -ArgumentList '--check-view' -Wait -WindowStyle Hidden -PassThru
$test.ExitCode
```

The view check uses an isolated workspace under work and writes work/studio.png and work/studio-check.json. See work/studio-error.log on failure.

## Supported inputs

Limits are 5,000 qualifying log events, 24 MiB serialized XML or report, 128 MiB PE, 256 MiB crash input and 256 imported stack frames. The XML reader supports UTF-8 and BOM-marked UTF-16. ELF, 32-bit PE, live monitoring, and enterprise accounts are outside this release.

Microsoft references include [Sysmon ImageLoad](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [exception streams](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_exception_stream) and [minidump modules](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_module).

## License

TraceGuard is available under the [MIT License](LICENSE). Third-party dependencies retain their own licenses and notices.
