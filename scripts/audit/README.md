# G-03 reproducible estimates

[中文报告](../../docs/audit/G03_ESTIMATES.zh-CN.md) · [English report](../../docs/audit/G03_ESTIMATES.md) · [Input mapping](models.py) · [Lock file](g03.lock) · [Full logs](results/raw) · [Summary](results/summary.json)

## Inspect the saved run

From the repository root with Python 3.9+ and its standard library, run

```sh
python3 -X utf8 -B scripts/audit/verify.py
```

On Windows use `python -B scripts/audit/verify.py`. All evidence reads and writes specify UTF-8, including under GBK. This reads the checked-in files, checks SHA-256 lists against a fixed set of paths, compares the model to Go constants, rebuilds the summary in a temporary directory, checks the printed costs and evaluates the binomial tail at each confidence limit. It requires neither Sage nor Docker. The checks detect drift. Authenticity depends on the source revision and review of the lock file.

## Recompute on Linux

Use Bash 4+, GNU coreutils and tar, Python 3.9+, curl, and a Linux amd64 Docker engine. The recorded run used Ubuntu 24.04 in WSL2, Docker Engine 29.1.5, Sage 10.6 and Python 3.12.5 inside the container. Allow space for the Sage image. The runner groups six estimates at a time alongside up to two independent references. Each container is capped at two CPUs, 3 GiB, 160 processes and 1,200 seconds. Use a dedicated machine with capacity for these jobs.

Choose a fresh output path. The first command fetches only the pinned public sources and image, then computes offline. The second checks the new directory.

```sh
bash scripts/audit/run.sh --fetch /tmp/g03-first
python3 -X utf8 -B scripts/audit/verify.py /tmp/g03-first
```

With those artifacts cached, omit `--fetch` for a fully offline rerun. An optional second path selects the archive cache (default `$HOME/.cache/threshold-mldsa-g03`). Docker must already have the image by digest.

```sh
bash scripts/audit/run.sh /tmp/g03-repeat
python3 -X utf8 -B scripts/audit/verify.py /tmp/g03-repeat
diff -u scripts/audit/results/summary.json /tmp/g03-repeat/summary.json
```

The two source archives are verified before extraction. Docker uses the pinned index, platform and image ID. The lock also records the platform manifest. The container has no network, a read-only root and read-only source mounts, and a temporary filesystem for Sage. Only public parameters enter the computation. No Go binaries, service credentials, keys or transcripts are required.

## Interpreting the files

1. [estimate.py](estimate.py) runs both standard controls before threshold cases. [report.py](report.py) checks eight returned methods, finite costs for the six lattice methods, identical environments, inputs and integer ADPS16 Core-SVP controls. A mismatch stops the run. The published block size is reported separately with its signed difference. [reference.py](reference.py) uses the authors’ classical primal and dual optimizers as an independent comparison.
2. [screening.py](screening.py) performs a separate 20,000-trial experiment per profile. Each threshold view then gets its own `LWE.estimate` invocation, including views with identical single-share inputs. The final report checks that the three exposed views agree. Only `bdd_mitm_hybrid` log₂(rop) permits an absolute difference of 1e-12 across runs. All other summary fields, the minimum method, file hashes and regenerated summary for each bundle still require exact agreement.
3. Each `raw/*.log` retains combined stdout and stderr. For LWE cases the final `results` line includes all returned fields even when upstream skips a console row. Sage values use its string representation. Numeric `log2_rop` comes from the in-memory cost before printing. A missing finite cost is distinct from a missing method.
4. [scripts.sha256](results/scripts.sha256) covers the calculation scripts and lock. [SHA256SUMS](results/SHA256SUMS) covers that manifest, the image ID, raw logs and generated summary. The runner writes the final manifest only after successful checks. Keep the entire output directory. The verifier itself is independent of the calculation.

## Evidence history and Phase A

The archived `29ad851` logs and summary remain byte-identical. They were reprocessed after the Windows encoding fix. The manifests identify the current report generator. The old generator and manifests remain in `29ad851`. A separate Linux rerun differed in three `MLDSA65Default` logs (one corrupt, zero transcript and aggregate proxy), confined to MITM hybrid numerical fields. The largest absolute log₂ cost change was 2.274e-13 or less. A literal `diff` can report that drift even when both bundles verify.

Run `python -B -m unittest discover -s scripts/audit -v` from the repository root to exercise offline verification with locale defaults, the narrowly scoped float tolerance and precision bounds.

Run `python -B scripts/audit/phase_a_budget.py` to check the separate [G-02 allocation](../../docs/SECURITY_PROOF.md) and [G-01 precision arithmetic](../../docs/audit/G01_SAMPLER.md). This standard-library calculation is outside the G-03 manifest. It reads the Go profiles, derives the per-path Rényi and additive budgets, checks fine-bin ratios and boundary bounds, then prints candidate widths, random bytes and Horner steps per honest slot. It also checks normalized rejection error, retry bounds and CDF scan volume. Runtime is measured separately below.

The saved analysis uses the public constants at `4b8137e`. Compare like-for-like models using the reports. The block size, Core-SVP exponent, MATZOV work estimate and conditional probability factor answer different questions.

## G-02 ideal interaction

Run `python -B scripts/audit/ideal_simulation.py` to check the numerical bounds in [§§4.3–4.6](../../docs/SECURITY_PROOF.md) and `python -B -m unittest discover -s scripts/audit -p test_ideal_simulation.py` for the bilingual table and signed-measure regression. These checks use exact fractions, including the rounding cells of a small one-dimensional example. The uniform matrix estimate requires separate setup analysis. No script estimates the R2-02 computational advantage. Run `go test -count=1 -run '^TestG01SignV5Golden$' .` to check the commitment input, aggregate challenge and accepted opening equation on both key generations.

### A-R2 statistical comparison and review checks

Run `python -B -m unittest discover -s scripts/audit -p 'test_a_r2*.py' -v` to check the [Phase A input table](../../docs/audit/A_R2.md), the dependence of the two rounded blocks and the common uniform comparison in a toy experiment. The table uses the Go profiles and the full canonical opening width. Its final column is the ceiling of the single-path multiplier for three honest parties. The regressions also check joint CRT projections, inverse-root pairing, an ungrouped sum and both languages of the [statistical lemma](../../docs/audit/A_R2_STATISTICAL.md).

Run `python -B scripts/audit/a_r2_statistical.py` for the Gaussian diagnostic followed by six exact bounds. The rational calculation uses the rounded ellipsoid and sums over all nonempty root supports. The last line assumes fresh ideal draws and an independent unprogrammed classical matrix oracle without setup conditioning. Review the argument and these premises separately.

### Average cap replay

Run `python -B scripts/audit/average_cap.py` and `python -B -m unittest discover -s scripts/audit -p test_average_cap.py -v` from the repository root for [G-02 §4.7](../../docs/SECURITY_PROOF.md). The 0.85 threshold column is in thousandths rounded up. The four loss columns use the floor of the negative base-two logarithm. The Default (E) line requires the stated share energy ceiling. Default KS2 enforces U1 + 36 U2 ≤ 174893. Run `go test -count=1 -run 'TestDefaultEnergy|TestG07|TestG01SignV5Golden' .` for the boundary, compatibility and vector tests. Use the universal row for Default KS1 without separate energy evidence.

The script uses rational arithmetic. For an exponential, divide the absolute argument by 256, sum the series through degree 32 and bound the remaining positive tail by twice the first omitted term. For negative arguments invert the partial sum. Round up on a 128-bit fractional grid initially and after each of eight squarings. The checks cover small signed supports, projected quadratic forms, setup thresholds and the bilingual results. They do not certify floating-point screening or the ROM assumptions.

## G-01 offline prototype replay

From the repository root on little-endian Linux x86-64 with Python 3.12 and g++ 13, select an available logical CPU. The saved run used CPU 2.

```sh
taskset -c 2 python3 -B scripts/audit/bench_sampler.py --rounds 3 > /tmp/g01-run.csv
python3 -B -m unittest discover -s scripts/audit -v
```

[Driver](bench_sampler.py) builds [C++17 kernels](bench_sampler.cpp) in a temporary directory with `-O3 -march=native -Wall -Wextra -Werror`. It constructs 210-digit decimal CDF fixtures outside the timer. The independent longer expansion supplies the anchors and interior probes near both ends of each segment. The executable checks 2,146 exponent inputs against direct integer division, 320 one-bit patterns at each possible Bernoulli exponent, an equality case and 1,824 signed CDF probes. It consumes every output index in a checksum and checks rough mean and second moment after timing. These checks do not certify the coefficients, accuracy of all outputs or constant-time code generation.

[Saved run](sampler_bench.csv) on 2026-12-12 used an Intel Core i5-14600KF, WSL2 Ubuntu 24.04, kernel 5.15.167.4-microsoft-standard-WSL2, Python 3.12.3 and g++ 13.3.0. Round 0 warms each combination. For rounds 1–3 the route order alternates within each source. Report median steady-clock milliseconds for one party generating K slots. Regressions recompute published medians from all 48 rows. Timing and system-source digests vary. Synthetic digests are reproducible with the same fixtures and code. Do not compare times across machines as a speed guarantee.

Both paths generate sign and magnitude grid indices with implicit midpoints. The synthetic source is SplitMix64 for cost tracking only. The system source buffers Linux `getrandom` in 64 KiB chunks. `coin_bytes` counts words consumed, excluding any unused final buffer. The CDF kernel folds the quantile and reads all positive thresholds and coefficients on each coordinate. Rejection uses eight words per trial plus F/64 words on success. Both round entropy consumption up to whole words. Raw coins and sampled indices are never saved. The driver fails on exhausted retries or failed checks. These offline kernels have no production erasure or side-channel assurances and do not run Drop-2 normalization or signing.

## Go v5 mask tests and diagnostics

[Python](test_g01_go.py) derives F/64 and a from [the budget](phase_a_budget.py) and compares all three profiles to [the shared fixture](../../testdata/g01_config.json). The tagged Go test compares the compiled sampler to the same fixture. Test both sides when changing parameters. Recheck heap placement with `go build -gcflags=-m=2 .` for each GOOS/GOARCH pair and look for `new(g01Coins) escapes to heap` in the batch factory. Allocation and best-effort clearing require separate review.

Run from the repository root. The default suite checks [signing vectors](../../testdata/sign_v5.json). The `g01proto` tag adds test files only. The timer requires an explicit environment switch.

```sh
go vet -tags g01proto ./...
go test -count=1 -tags g01proto -run 'G01|Oracle' -skip '^TestG01Measure$' .
CGO_ENABLED=0 GOAMD64=v1 go test -c -tags g01proto -o /tmp/g01.test .
G01_MEASURE=1 taskset -c 2 /tmp/g01.test -test.run '^TestG01' -test.v -test.count=1
go tool objdump -s 'mldsa.g01(Probability|Bernoulli|Trial$|Mul|Inverse|Quantize)' /tmp/g01.test
python3 -B -m unittest discover -s scripts/audit -v
```

[Mask code](../../g01_mask.go) uses [math/bits](https://pkg.go.dev/math/bits#Mul64) for multiword operations. [Oracles](../../g01_oracle_test.go) alone use big integers on public fixtures. Uniform replay checks three C++ synthetic digests, including discarded-bit conventions. The selected strip sampler reads directly from [crypto/rand](https://pkg.go.dev/crypto/rand) through a new 64 KiB buffer per batch. See [G-02 entropy assumptions](../../docs/SECURITY_PROOF.md). CI explicitly skips `TestG01Measure`, even if the timing switch is set.

[Measurement code](../../g01_measure_test.go) ran on 2026-12-12 using Go 1.25.0 cross-built on Windows for linux/amd64 v1, CGO disabled, on the same WSL2 CPU 2 as the C++ experiment. The [batch CSV](g01_direct_batch.csv) and [Welch CSV](g01_direct_welch.csv) contain the corresponding stdout records with the leading `batch,` or `welch,` removed. Keep the header and round 0. Profile IDs 3, 1 and 2 identify MLDSA44, MLDSA65Default and MLDSA65ExportCompat. The saved run includes 72 batches and 15 comparisons. Python recomputes both language tables, byte counts and Welch scores. The [old batches](g01_go_batch.csv) and [old diagnostics](g01_go_welch.csv) are unchanged historical evidence. Replay them at `82e36d1`.

`logical_bytes` counts bytes consumed from the stream, excluding unused buffer tails. Zero means uncounted for float or no generation for normalization. The `strip-` prefix selects the integer cumulative table. All sources use the same fixed-width mapping. Each group rotates mode order and triggers GC before the timer. Float retains the library's unbuffered reader. Compare end-to-end mask costs with that baseline, including its different entropy access pattern.

The post-integration Windows [batches](g01_windows_batch.csv) and [Welch rows](g01_windows_welch.csv) were captured on 2026-12-13. See [G-01 §7.1](../../docs/audit/G01_SAMPLER.md) for environment and scope. Build as above with a Windows output path, set `G01_MEASURE=1`, and run only `-test.run ^TestG01Measure$ -test.v` with process affinity mask 4. The measured binary SHA-256 was `047994c1ce5db82aff4d450de663e197a00431850e2bcd8cd6443106d91fffb0`. The new `decision` rows time the sum and comparison with one common outcome. The earlier WSL files retain their original 15 groups. Replay those at `1908737`. CI checks recorded statistics without timing fresh executions.

### Collect a fresh Linux hardware run

Run from a clean checkout on each target separately. Set CPU to an available logical core. Keep the new directory with its raw log, build metadata and disassembly. Record the actual hardware, virtualization status, load, power policy and entropy path alongside it. A missing virtualization indicator does not certify a physical host.

```sh
set -eu
CPU=2
out=$(mktemp -d)
echo "$out"
git rev-parse HEAD > "$out/revision"
git status --porcelain > "$out/status"
uname -smr > "$out/kernel"
LC_ALL=C lscpu > "$out/cpu"
echo "$CPU" > "$out/core"
CGO_ENABLED=0 go test -trimpath -c -tags g01proto -o "$out/g01.test" .
go version -m "$out/g01.test" > "$out/build"
sha256sum "$out/g01.test" > "$out/sha256"
go tool objdump -s 'mldsa\.g01' "$out/g01.test" > "$out/g01.asm"
test -s "$out/g01.asm"
G01_MEASURE=1 taskset -c "$CPU" "$out/g01.test" -test.run '^TestG01Measure$' -test.v > "$out/raw.log"
python3 -B scripts/audit/test_g01_go.py "$out/raw.log"
```

The final command checks mode and trial counts, logical byte totals, strata and Welch arithmetic without comparing new times to archived medians. Review the generated code, inlined callers and timing evidence on each platform separately. A successful replay makes no constant-time claim.

Welch rows record fixed class 0, fresh class 1, sample variances and signed t. `coordinate32` and `strip32` group 32 repetitions of a coordinate with the same successful trial number. `normalize` has no retries. Use the difference of means divided by the square root of the sum of each variance divided by its sample count. Neither these measurements nor disassembly spot checks establish constant time.
