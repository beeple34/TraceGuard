# Transfer of DLL name profiles across package families

Which module names carry over to unfamiliar tools? We fixed the families before collecting the final series. The nine calibration families supplied a union of DLL basenames. Diffutils, dos2unix, findutils, grep, ninja, sed, tar and xz contributed only evaluation data. Each build ran 24 times with the version flag. Windows and MSYS2 library basenames observed in each child were deduplicated within that run.

Of 17,898 evaluation observations from 1,584 launches, 527 names counted with repetition were outside the calibration union. The discrepancies came from grep (47) and xz (480). A check against direct EXE imports instead produced 12,789 discrepancies. Shared runtime dependencies can explain many such differences.

With equal weight for each held-out family, mean novelty was 2.13%. A family bootstrap gave approximate 95% endpoints of 0.00% and 4.51%. Mean direct-import discrepancy was 70.58% with endpoints of 67.52% and 73.33%. We sampled eight families with replacement 4,000 times and used ordered estimates 100 and 3,900. The random seed was 301. Eight related families provide limited evidence for broader deployment.

This is a name inventory test. It cannot evaluate malicious behavior, recall or DLL integrity. Shared MSYS2 infrastructure and the short observation window constrain generalization. See [protocol](../STUDIO.md) and [independent calculation](../scripts/verify_fleet.py).