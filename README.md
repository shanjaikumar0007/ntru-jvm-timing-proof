# Runtime-Dependent Timing Behavior in Bouncy Castle’s Java NTRU Implementation Across HotSpot JVM Configurations

This archive contains the **follow-up measurements** used in the revised manuscript. The study compares Bouncy Castle 1.85 and 1.86 for the ntruhps2048509 parameter set on GitHub-hosted Ubuntu 24.04 x86-64 runners. The archive covers the follow-up run only. It does not contain the earlier bare-metal measurements or their compiler output.

## Where to start

- [Table S1](supplement/Table-S1.csv) lists all 42 comparisons, including the controls, key-variation tests and mixed build. Each row identifies a raw CSV by JDK, version, JVM mode and workload.
- [Raw paired observations](results/full/raw/) contain the measured batch durations. [Summary statistics](results/full/summary_tables.csv) and [checkpoint trajectories](results/full/checkpoints_trajectory.csv) are the original analysis outputs.
- [Full C2 compiler output for v1.85](logs/asm_v185_c2.txt) and [v1.86](logs/asm_v186_c2.txt) are the source records for Figure 8. Download the text files to view all lines. Figure 8 presents selected excerpts and a summary.
- [Figure PDFs](supplement/figures/) and [performance data](supplement/Performance.csv) accompany the revised manuscript.

## Manuscript guide

| Item | Evidence | What to check |
| --- | --- | --- |
| Table 1 | [JDK 17](logs/jdk17_version.txt), [JDK 21](logs/jdk21_version.txt), [JDK 25](logs/jdk25_version.txt), [processor](logs/cpu_info.txt), [kernel](logs/kernel_info.txt) | The environment logs describe the job that recorded them. The two main versions ran in separate jobs. |
| Table 2 and [Figure 3](supplement/figures/Figure3.pdf) | Table S1, rows for ctrl_neg and ctrl_pos | The interpreted negative control met the detection criteria. The default tiered positive control missed them. |
| Table 3 | [v1.85](logs/verify_185.txt), [v1.86](logs/verify_186.txt), [mixed build](logs/verify_patch.txt) | Functional checks for the cases tested |
| Tables 4–5 and [Figure 4](supplement/figures/Figure4.pdf), [Figure 5](supplement/figures/Figure5.pdf) | OpenJDK 21 rows in Table S1 and the corresponding raw files | Mean and median times per call for each class |
| Table 6 and [Figure 6](supplement/figures/Figure6.pdf) | [Checkpoint data](results/full/checkpoints_trajectory.csv) and the First_n and Confirm_n fields in Table S1 | The start and confirmation of a persistent threshold crossing |
| Table 7 and [Figure 7](supplement/figures/Figure7.pdf) | C2 mod3 rows for JDK 17, 21 and 25 | Signed differences and individual 95% confidence intervals. Divide both batch interval endpoints in the summary by batch size. |
| [Figure 8](supplement/figures/Figure8.pdf) | Full C2 files above, [bytecode comparison](logs/bytecode_diff.txt) and [compilation logs](logs/) | Compilation IDs and line numbers identify the selected blocks in the original text files. |
| Table 8 and [Figure 9](supplement/figures/Figure9.pdf) | [Performance data](supplement/Performance.csv) | Mean latency across both classes and percentage change relative to v1.85 |

## Reading the measurements

The 42 headerless CSVs use the filename pattern `JDK_version_mode_workload.csv`. For example, [21_1.85_C2_decaps.csv](results/full/raw/21_1.85_C2_decaps.csv) contains one comparison. The eight columns in order are JDK, version, mode, workload, launch number, within-launch sample index, D₀ batch time in ns and D₁ batch time in ns. Each file contains 10 JVM launches × 5,000 pairs. D₀ was measured first in every pair.

| Workload | Classes compared | Calls per timed batch |
| --- | --- | --- |
| modQ and mod3 | 509 coefficients drawn from {0, 1, 2} or {2045, 2046, 2047}. The measured routines were modQPhiN() and mod3PhiN(). Time includes restoring the working array. | 64 |
| decaps | One valid ciphertext and a modified copy under the same private key | 1 in INT and 8 in compiled modes |
| keyvar | One ciphertext evaluated with two fixed private keys. Ciphertext validity may differ between keys. | 1 in INT and 8 in compiled modes |
| ctrl_neg and ctrl_pos | Synthetic controls | 1 |

Divide each batch time by its batch size to obtain ns per call. The signed difference is D₀ minus D₁. For example, the two v1.85 C2 decapsulation means were 325,784.91 and 325,175.43 ns per call. Their difference was 609.48 ns. Table 8 averages the two means to give 325.48 µs per call. The plots can use a restricted display range. Reported class means use all observations.

## Statistical interpretation

The analysis uses the ten launch-level paired differences (nine degrees of freedom). Table S1 lists 32 main comparisons, four controls, two mixed-build comparisons and four additional cross-JDK comparisons. The label `1.85-helpers-only` denotes replacement of the NTRU mathematics package in v1.85 with classes from v1.86. This comparison cannot isolate three individual helpers.

Final detection requires both |t| > 4.5 and a Benjamini–Hochberg adjusted two-sided p-value below 0.05 across the 42 follow-up comparisons. Cohen_abs_d uses pooled observation variability. Paired_abs_dz uses variability across launch differences. MDE80_ns and MDE90_ns describe sensitivity at the 4.5 threshold before multiple-testing adjustment.

Each checkpoint adds 50 pairs per launch, or 500 observations per class. First_n marks the first of five consecutive checkpoints above 4.5 and Confirm_n marks the fifth. A blank or “none” indicates no such sequence. Crossing this threshold earlier in the run does not determine the final statistical decision.

The fixed measurement order, control results and separate benchmark jobs limit causal interpretation. Intermediate coefficient distributions during decapsulation were not measured. The timing comparisons alone cannot establish secret-dependent leakage, its instruction-level cause or constant-time execution.

## Archive provenance and integrity

The GitHub export used for this analysis identifies source revision `9bb4403fb0bc5fafa6abab90f2eaf5b9b224fe4b`. Its SHA-256 digest is `3133ce681ac4195ec7dbe98d79b4bc69726689f193bd972c65b37ba9a97e355f`. This identifier refers to the source export before the supplementary materials were added.

The raw data, original summaries, checkpoint file, logs and [statistical analysis script](scripts/analyze_and_plot.py) are preserved from that export. The supplementary tables and figure PDFs are derived materials. The script's default plots differ in layout from the manuscript panels. The [checksum manifest](SHA256SUMS.txt) covers the evidence files in the supplementary archive. To check the unmodified downloads on Linux, run `sha256sum -c SHA256SUMS.txt` from the extracted archive root.
