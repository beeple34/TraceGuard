# What changes across two Windows utility deployments?

## Question

When a reviewed deployment changes, can a DLL keep its filename and change its identity across many applications at once?

## Method

The experiment used 31 GNU Coreutils programs for Windows x64 from MSYS2. Set 1 used coreutils 8.32-5 and libiconv 1.18-2. Set 2 used coreutils 9.0-1 and libiconv 1.19-1. Both used the same MSYS2 runtime, libintl and GMP package versions. The [package hashes](../scripts/packages.lock.json) identify the exact inputs.

Each executable ran 17 times with standard input redirected. The collector inspected the memory mappings of its own child while input was pending, polling for the three expected libraries in the package directory. The process then received the same small input and had to exit successfully. Reported time includes collection overhead. We retained only names, release and repeat indices, split, hashes, exit code and duration. No package binaries are redistributed.

## Findings

All 62 executable digests differed. Each of the 1,054 successful launches recorded three local library mappings. The two sets shared the digests of msys-2.0.dll and msys-intl-8.dll. All 31 utilities saw a changed digest at msys-iconv-2.dll. A maintainer can review the shared dependency update once and document which deployment includes it.

Only pr produced two distinct stdout hashes. Both values occurred within each release. An output difference between two isolated runs would be weak evidence of a release change. The reduced data cannot establish the exact cause of the variation.

## Interpretation and limits

The libiconv upgrade was deliberate. This is a joint package change and does not isolate a causal effect of the Coreutils update. All utilities share one ecosystem. The three-library collection condition and matching success checks constrain the result. Snapshots can miss brief loads and do not provide event order. A field study would need independent applications, environments and naturally occurring upgrades.

## Reproduction

Run `python -I scripts/verify_series.py` from the root to check the shipped data. For fresh measurement use the source archive, build the project, install Git for Windows at its default location and run `python -I scripts/corpus.py --target work/new.jsonl`, then `python -I engine/evaluate.py work/new.jsonl`. Use a fresh name each time. The collector needs the pinned packages and signatures from repo.msys2.org or a populated work/msys cache. It verifies the hashes, then package signatures with gpgv using the pinned MSYS2 keyring. The keyring was obtained from the same package source. Package availability and elapsed times may change.

[Reduced runs](series.jsonl) · [Imports](series.imports.json) · [False-positive analysis](FALSE-POSITIVES.md)
