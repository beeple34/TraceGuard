# When an approved DLL update looks unexpected

**A controlled Windows x64 study of static imports, frozen references and build-specific references**

A program legitimately loads a plugin that its PE import table does not name. The next release updates that plugin at the same relative path. How many review flags can each of three simple rules avoid while still noticing deliberately changed module sets?

## Result

Three repetitions of eight conditions produced 24 process launches and 54 observations of application-local libraries. The two hosts each imported sensor1.dll and loaded the feature library dynamically. The import-only rule flagged all 12 legitimate dynamic loads. The frozen reference flagged the six legitimate loads of the second version's updated feature. The version-specific reference accepted all 36 expected observations. Each rule flagged all 18 deliberately introduced deviations.

| Rule | TP | FP | TN | FN | Precision | Recall | FP rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PE import names | 18 | 12 | 24 | 0 | 60% | 100% | 33.3% |
| Frozen v1 paths and hashes | 18 | 6 | 30 | 0 | 75% | 100% | 16.7% |
| Build-specific paths and hashes | 18 | 0 | 36 | 0 | 100% | 100% | 0% |

These scores measure agreement with the declared lab policy. All DLLs are harmless. No malware samples or real incident logs contributed to these numbers.

## Experimental design

Two separately compiled hosts use a common statically imported library. Each release has its own approved feature DLL build. The launcher stages a fresh directory, checks artifact identities against a build manifest, runs the known host and checks its observed module set against the expected case. Incomplete cases abort the study. Files under the working directory are hashed again after the host exits. A file hash identifies the on-disk fixture, not a byte-for-byte capture of mapped memory.

The host snapshots its own modules after loading the chosen plugin. Only local DLLs enter the data. A snapshot can miss a transient module loaded and unloaded earlier. There is no ordering claim about individual loads. Startup times include process creation, startup and exit. Staging and cleanup contribute to the total wall time. The observed median process duration was **439.570 ms** and the series took **15,546.74 ms** on the test machine. These figures do not isolate monitoring overhead.

| Case | Expected local DLLs | Labeled deviation |
| --- | --- | --- |
| Standard | Core and approved release plugin | None |
| Replacement | Core | Different benign feature build at the approved path |
| Relocation | Core | Approved feature bytes in a different directory |
| Extension | Core and approved release plugin | An extra benign module |

The case table defines the labels before measurement. Each build contributes six expected local DLL observations and three deviations per repetition. Across the two builds there are 12 expected observations and six deviations per repetition. Observations from one launch are correlated. The data contain eight distinct conditions, not 54 independent test cases.

## Rules and interpretation

1. **Static imports** compares each observed DLL basename with regular and delayed PE imports. This rule flags the dynamic plugin even in normal use.
2. **Frozen v1** compares relative paths and SHA-256 values with the approved version 1 package. It treats an ordinary version 2 update as drift.
3. **Versioned** selects the manifest for the measured host build. It checks the same relative paths and SHA-256 values against that version's known package.

A true positive is a labeled deviation flagged for review. A false positive is an expected module flagged for review. Precision is TP/(TP+FP), recall is TP/(TP+FN), and the false-positive rate is FP/(FP+TN). Missing hash evidence in a known path produces Unknown and is reported separately. There were no unknowns in these controlled runs.

The versioned method has an informational advantage. It knows the intended deployment layout, which also defines the labels. Its perfect result on this small matrix is a consistency check. It cannot establish performance on unseen packages. The static rule also gets every deviation here because all the changed libraries happen to be outside the import table. No confidence interval or extrapolation to malware detection is warranted.

## Reproduce or audit

Run `python -I scripts/research.py` against the included [CSV](research/observations.csv) and [manifest](research/manifest.json). The verifier checks the CSV digest, expected artifact identities and composition of every case, independently derives labels from case and module names and recomputes all confusion matrices. It has no dependency on the desktop application or pefile.

The CSV excludes process IDs, timestamps, machine names and absolute paths. Timings repeat for modules observed in the same launch. Group by application, case and repeat to calculate launch-level timing. SHA-256 of the included CSV is `16e86bb559705ba4f03bd201002a45f983b9c67d476fa98c9101e31df350e344`.

For fresh measurements follow the [build and export procedure](README.md). Local builds can have different hashes and timing. A stronger follow-up would freeze a policy before evaluating independently collected benign releases and report false positives by release and application, including unknowns. The separate Sysmon importer uses computer and process path as its scope. It cannot infer the host build from a module hash.
