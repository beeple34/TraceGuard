# Measuring false alerts on routine DLL loads

## Design

We evaluated three policies against the [same two deployments](UPDATE-DRIFT.md). We treated the controlled local DLL mappings as expected. Each tool and release contributed two initial calibration runs and fifteen later evaluation runs. Calibration involved 124 launches. The evaluation involved 930 launches and 2,790 module observations. These are repeated measurements of the same builds. The split holds out runs only.

## Findings

| Policy | False alerts | Expected mappings accepted | False-positive rate |
| --- | ---: | ---: | ---: |
| Direct import name | 900 | 1,890 | 32.26% |
| First deployment name and hash | 465 | 2,325 | 16.67% |
| Per-deployment name and hash | 0 | 2,790 | 0.00% |

All 900 direct-import discrepancies involved msys-iconv-2.dll. Only ptx listed all three local DLLs directly in both builds. A direct-import check flagged the remaining 30 tools on each of 15 runs in both deployments. The first-deployment profile flagged the changed libiconv digest in each of 31 tools on all 15 later evaluation runs in deployment 2.

## Practical meaning

A reviewed profile scoped to a deployment avoided repeated work in this stable environment. This requires an up-front review of each new release. Learning a profile from an unverified environment can accept an unwanted change. There were no labeled positive cases in this dataset, so recall and F1 are undefined. Zero observed alerts gives no guarantee for a new application. The [separate controlled experiment](../RESEARCH.md) contains labeled deviations.

The two articles analyze a single shared series. They do not represent independent replications. Repeated observations of a shared dependency are correlated. No confidence interval based on independent DLL draws is claimed.

## Audit

Run `python -I scripts/verify_series.py`. This standard-library verifier checks both file digests and recalculates the counts without loading the desktop engine. For an alternate calculation use `python -I engine/evaluate.py research/series.jsonl`. Check [the reduced data](series.jsonl) and [the direct import lists](series.imports.json) when reviewing a specific utility.
