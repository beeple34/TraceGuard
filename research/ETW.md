# A private ETW trace as an import regression test

The native trace fixture opens a private in-process ETW session and emits SceneReady and FrameReady through the TraceGuard.Lab provider. The fixture stops its own session before the importer reads the file. The expected frame field is 7.

On the test system Get-WinEvent rejected the private ETL format. Windows tracerpt decoded the provider events into XML. The current reader uses tracerpt for ETL, Get-WinEvent for EVTX and a shared XML normalization step. The test checks the named task and numeric field on a fresh trace.

Provider-specific payloads may still need manifests. The chart counts events in populated seconds and omits empty seconds. Preserving source ordering for ties avoids claiming a finer causal sequence. This test exercises one provider and does not establish compatibility with every kernel or application provider.