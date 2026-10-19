# Historical prototype material

This directory preserves the earlier prototype files separately from the two experiments in the current manuscript. Their contents are unchanged by the directory reorganization.

| Location | Contents |
| --- | --- |
| `legacy/bench/outputs/` | Earlier timing batches, smoke-test outputs, and summaries, including the original `*_sec128_v2.csv` files |
| `legacy/bench/figures/` | Earlier figures, including the scale-out illustration |
| `legacy/bench/merge_summary.py` | Summary-merging utility used by the earlier workflow |
| `legacy/src/instantiations/gq/` | Historical GQ prototype |
| `legacy/tests/test_correctness_gq.py` | Tests associated with that prototype |

The complete earlier source, scripts, and documentation are available at [baseline commit `d8affab48af8144407704f328b46262fd237d7a9`](https://github.com/sea0114/gic-prototype/tree/d8affab48af8144407704f328b46262fd237d7a9). Use that separate historical checkout to examine the original workflow. The archived GQ files are outside the installed package and default test suite.

The current paper's [measured data and figures](../bench/outputs/round3/r3_20261019_01/) have their own source and environment records. Earlier files are not inputs to those results; their `bits` fields do not describe the bit size of the current curves. The [repository README](../README.md) gives the current reproduction commands and fixed source/data versions.
