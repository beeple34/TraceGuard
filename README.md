# TraceGuard 3.1

The desktop now opens in a dark workspace. The build profile on Overview shows the embedded MSYS2 data. Select a metric and move along the chart to identify a build. Click a point to inspect the utility. Recent reports belong to the selected local project. The project database and archive format are unchanged.

Start with the [Studio 3 guide and research index](STUDIO.md). The new workspace includes offline crash symbolization, a private ETW fixture, cross-build comparisons, notebook publishing, a [limited expression SDK](sdk/README.md) and a 10,440-run version-query dataset. The older Coreutils dashboard remains separate.

Use Windows SDK x64 Debugging Tools for the CDB stack view. The optional public symbol lookup is disabled by default. Local symbol files belong in symbols/. The standard-library command `python -I -S scripts/verify_fleet.py` checks the new dataset.

## Existing workflows

A Windows x64 research workspace for studying unexpected DLL loads and false alerts. The desktop interface is in English. Measurements and research materials use English.

[Controlled DLL experiment](RESEARCH.md) · [Deployment changes](research/UPDATE-DRIFT.md) · [False alerts](research/FALSE-POSITIVES.md) · [Evidence handling](SECURITY.md) · [Release notes](RELEASE.md)

## Desktop walkthrough

Extract the entire Windows bundle to a writable folder. Run `TraceGuard.exe` with x64 CPython 3.12 on PATH, .NET Framework 4.8 and the x64 WebView2 Runtime. The included Python extensions target CPython 3.12. The previous WPF viewer is available as `TraceGuard.Classic.exe` and uses the default project's reports.

1. Choose **New analysis**, then **Sysmon demo**. Examine the synthetic timeline with Event IDs 1, 5 and 7. Use the process tree, module history and replay slider. Replay advances one event per step. The time intervals are illustrative. Import your own XML or EVTX via **Sysmon events**. **Save baseline** links a reviewed log for later comparison. Compare equivalent machines, paths, versions and time windows.
2. Open **Rules** and try the Sigma template on the timeline. Check the translation, save a version and run it. For YARA choose the bundled `build/lab/sensor1.dll`. Runs retain their exact source and priority. Assess findings, record your rationale and compare two runs on the same input. Sigma supports individual Windows Sysmon event rules translatable to a single SQLite selection with mapped fields. YARA scans one local file up to 64 MiB with includes disabled.
3. **PE explorer** opens an AMD64 EXE or DLL. Inspect headers, signature, section hashes, entropy, direct and delayed imports, exports and file offsets. The string view covers printable ASCII and Latin ASCII or Russian letters encoded as UTF-16LE, in chunks of 5–512 characters. The CycloneDX 1.5 inventory lists direct import names without inferring deployed versions or transitive dependencies. Compare two builds to inspect metadata differences.
4. **Reports** accepts a Windows minidump or a symbolized ReverseLab JSON stack. The dump reader extracts the exception and modules. Supply symbolized JSON for frames and source lines.
5. Under **Experiments** run 24 launches of benign teaching hosts. **Metrics** computes labeled confusion matrices. **Repeat** compares stable evidence and build identities across runs. The experiments view separately shows 1,054 measured launches of 31 GNU Coreutils tools across two deployments. Verify the bundled results with `python -I scripts/research.py` and `python -I scripts/verify_series.py`.
6. Use **Notebook** for versioned Markdown notes. **Snapshot** captures the report window into a note draft. Save the draft to link it to the report. **Graph** displays the evidence graph. **Projects** creates isolated workspaces, exports Markdown and HTML research notes, and transfers projects with attachments through .tgproject archives. Restores create a new copy. Keep a backup of data before moving machines.


The Windows ZIP contains runtime files and the dataset verifiers. The source ZIP adds compiler inputs, tests and packaging. Run `python -I scripts/package.py` after building to regenerate both archives.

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

## Layout and scope

- `native/` contains the self-observing C++ fixtures.
- `engine/` contains the measurement logic, XML and EVTX readers, PE inspection and crash metadata reader.
- `desktop/` contains the WPF shell. It communicates with a short-lived Python CLI process over standard input and output.
- `traceguard.py` stores reports and notes and produces exports. `scripts/research.py` verifies the published CSV without importing the detector.
- `fixtures/` contains synthetic XML. `research/` contains the measured, reduced dataset.
- Limits are 5,000 qualifying log events, 24 MiB serialized XML or report, 128 MiB PE, 256 MiB crash input and 256 imported stack frames. The XML reader supports UTF-8 and BOM-marked UTF-16. ELF, 32-bit PE, live monitoring, and enterprise accounts are outside this release.

Microsoft references include [Sysmon ImageLoad](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [exception streams](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_exception_stream) and [minidump modules](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_module).
