# From a controlled Windows exception to a source line

The C++ fixture constructs a TrainingRoom, enters RenderFrame and raises a handled application exception with code 0xe0424744. The exception filter captures a minidump with memory information and three application breadcrumbs before exiting. The fixture never attaches to another process.

A symbolization run with Windows SDK x64 CDB identified RenderFrame, LoadScene and wmain in fixture.cpp. The exception stream exposed 17 x64 register values. During development, a malformed embedded PDB filename produced module offsets alone. Rebuilding with the explicit fixture.pdb name restored source attribution. The regression test checks the source line against the local fixture.

A group key combines exception code with resolved frame names. Without symbols the fallback uses module and relative address or the report hash. Cross-build address changes can split a logical issue. Group counts require exposure denominators before drawing conclusions about regression rates. See [fixture source](../native/fixture.cpp) in the source archive.