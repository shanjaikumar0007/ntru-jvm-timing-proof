import sys
import pandas as pd
import numpy as np
from scipy import stats, optimize
import matplotlib.pyplot as plt
import glob, os

def ncp_for_power(df_val, t_crit=4.5, target_power=0.80):
    """Safely solve P(|T_df(ncp)| > t_crit) = target_power avoiding nct overflow at large ncp."""
    def power_fn(ncp):
        p_upper = stats.nct.sf(t_crit, df=df_val, nc=ncp)
        p_lower = stats.nct.cdf(-t_crit, df=df_val, nc=ncp)
        val = (0.0 if np.isnan(p_upper) else p_upper) + (0.0 if np.isnan(p_lower) else p_lower)
        return val

    lo, hi = 0.0, 1.0
    while power_fn(hi) < target_power and hi < 25.0:
        lo = hi
        hi += 1.0
    return optimize.brentq(lambda x: power_fn(x) - target_power, lo, hi, xtol=1e-9)

def get_batch_size(mode, target):
    if target in ("modQ", "mod3"):
        return 64
    if target in ("decaps", "keyvar"):
        return 1 if mode == "INT" else 8
    return 1

def apply_bh_fdr(df_in):
    out = df_in.sort_values("p_val").reset_index(drop=True)
    M = len(out)
    if M == 0:
        out["p_adj_bh"] = []
        return out
    raw_bh = (out["p_val"] * M / (np.arange(M) + 1))[::-1]
    out["p_adj_bh"] = np.minimum(np.minimum.accumulate(raw_bh)[::-1], 1.0)
    return out

if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
    ncp80 = ncp_for_power(9, t_crit=4.5, target_power=0.80)
    ncp90 = ncp_for_power(9, t_crit=4.5, target_power=0.90)
    assert abs(ncp80 - 5.588467) < 1e-4, f"Unexpected ncp80: {ncp80}"
    assert abs(ncp90 - 6.246197) < 1e-4, f"Unexpected ncp90: {ncp90}"
    print(f"SELFTEST_OK: ncp80={ncp80:.6f}, ncp90={ncp90:.6f}")
    print(f"Check SD=0.79ns -> MDE80={ncp80 * 0.79 / np.sqrt(10):.3f} ns, MDE90={ncp90 * 0.79 / np.sqrt(10):.3f} ns")
    print(f"Check SD=9.49ns -> MDE80={ncp80 * 9.49 / np.sqrt(10):.3f} ns, MDE90={ncp90 * 9.49 / np.sqrt(10):.3f} ns")
    sys.exit(0)

expected_launches = int(sys.argv[1]) if len(sys.argv) > 1 else 10
expected_samples = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
out_dir = sys.argv[3] if len(sys.argv) > 3 else "results/full"

os.makedirs(f"{out_dir}/figures", exist_ok=True)
files = sorted(glob.glob(f"{out_dir}/raw/*.csv"))
if not files:
    raise RuntimeError(f"No raw CSV files found in {out_dir}/raw/")

df = pd.concat([pd.read_csv(f, names=["jdk","version","mode","target","launch","iter","d0","d1"]) for f in files], ignore_index=True)

if df.isna().any().any():
    raise ValueError("NaN or missing entries detected in raw timing dataset.")
dup_count = df.duplicated(subset=["jdk", "version", "mode", "target", "launch", "iter"]).sum()
if dup_count > 0:
    raise ValueError(f"Detected {dup_count} duplicate measurement rows.")

rows = []
traj_rows = []
ncp_80 = ncp_for_power(expected_launches - 1, t_crit=4.5, target_power=0.80)
ncp_90 = ncp_for_power(expected_launches - 1, t_crit=4.5, target_power=0.90)

for (jdk, ver, mode, tgt), grp in df.groupby(["jdk", "version", "mode", "target"]):
    launches_present = grp["launch"].nunique()
    if launches_present != expected_launches:
        raise ValueError(f"Incomplete launches for {(jdk,ver,mode,tgt)}: found {launches_present}, expected {expected_launches}")
    counts_per_launch = grp.groupby("launch")["iter"].count()
    if not (counts_per_launch == expected_samples).all():
        raise ValueError(f"Incomplete sample counts per launch for {(jdk,ver,mode,tgt)}: {counts_per_launch.to_dict()}")

    bsz = get_batch_size(mode, tgt)
    launch_means = grp.groupby("launch")[["d0", "d1"]].mean()
    diffs = launch_means["d0"] - launch_means["d1"]
    mean_d0, med_d0, sd_d0 = grp["d0"].mean(), grp["d0"].median(), grp["d0"].std(ddof=1)
    mean_d1, med_d1, sd_d1 = grp["d1"].mean(), grp["d1"].median(), grp["d1"].std(ddof=1)
    delta = diffs.mean()
    sd_delta = diffs.std(ddof=1)
    K = len(diffs)
    se_delta = sd_delta / np.sqrt(K)
    t_cluster = delta / se_delta if se_delta > 0 else 0.0
    p_val = 2 * stats.t.sf(abs(t_cluster), df=K-1)
    t_crit_975 = stats.t.ppf(0.975, df=K-1)
    ci_low = delta - t_crit_975 * se_delta
    ci_high = delta + t_crit_975 * se_delta

    t_pooled, _ = stats.ttest_ind(grp["d0"], grp["d1"], equal_var=False)
    d_ks, _ = stats.ks_2samp(grp["d0"], grp["d1"])
    s_pooled = np.sqrt((sd_d0**2 + sd_d1**2) / 2.0)
    cohen_d = abs(mean_d0 - mean_d1) / s_pooled if s_pooled > 0 else 0.0
    paired_d = abs(delta) / sd_delta if sd_delta > 0 else 0.0

    mde_thresh_45 = 4.5 * se_delta
    mde_power80_45 = ncp_80 * se_delta
    mde_power90_45 = ncp_90 * se_delta
    p99_all = np.percentile(np.concatenate([grp["d0"], grp["d1"]]), 99)

    step_cp = max(1, expected_samples // 100)
    checkpoints = list(range(step_cp, expected_samples + 1, step_cp))
    t_traj = []
    for cp in checkpoints:
        sub = grp[grp["iter"] < cp]
        l_m = sub.groupby("launch")[["d0", "d1"]].mean()
        df_cp = l_m["d0"] - l_m["d1"]
        se_cp = df_cp.std(ddof=1) / np.sqrt(K)
        tc = df_cp.mean() / se_cp if se_cp > 0 else 0.0
        t_traj.append(abs(tc))
        traj_rows.append({
            "jdk": jdk, "version": ver, "mode": mode, "target": tgt,
            "n_total": cp * K, "abs_t_cluster": round(abs(tc), 3)
        })

    mtd_first = f">{expected_samples * K}"
    mtd_confirm = f">{expected_samples * K}"
    for idx in range(len(checkpoints) - 4):
        if all(x > 4.5 for x in t_traj[idx:idx+5]):
            mtd_first = str(checkpoints[idx] * K)
            mtd_confirm = str(checkpoints[idx + 4] * K)
            break

    rows.append({
        "jdk": jdk, "version": ver, "mode": mode, "target": tgt, "batch_size": bsz,
        "mean_d0_batch_ns": round(mean_d0, 1), "med_d0_batch_ns": round(med_d0, 1), "sd_d0_batch_ns": round(sd_d0, 1),
        "mean_d1_batch_ns": round(mean_d1, 1), "med_d1_batch_ns": round(med_d1, 1), "sd_d1_batch_ns": round(sd_d1, 1),
        "delta_batch_ns": round(delta, 1),
        "mean_d0_per_call_ns": round(mean_d0 / bsz, 2),
        "mean_d1_per_call_ns": round(mean_d1 / bsz, 2),
        "delta_per_call_ns": round(delta / bsz, 2),
        "ci95_batch_low": round(ci_low, 2), "ci95_batch_high": round(ci_high, 2),
        "sd_delta_batch_ns": round(sd_delta, 2), "t_pooled": round(t_pooled, 2), "t_cluster": round(t_cluster, 2),
        "d_ks": round(d_ks, 3), "cohen_d": round(cohen_d, 3), "paired_d": round(paired_d, 3),
        "p99_batch_ns": round(p99_all, 1),
        "mde_thresh45_batch_ns": round(mde_thresh_45, 3),
        "mde_power80_45_batch_ns": round(mde_power80_45, 3),
        "mde_power80_45_per_call_ns": round(mde_power80_45 / bsz, 3),
        "mde_power90_45_batch_ns": round(mde_power90_45, 3),
        "mtd_45_first": mtd_first, "mtd_45_confirm": mtd_confirm, "p_val": p_val
    })

res_all = apply_bh_fdr(pd.DataFrame(rows))
res_all.to_csv(f"{out_dir}/summary_tables.csv", index=False)
pd.DataFrame(traj_rows).to_csv(f"{out_dir}/checkpoints_trajectory.csv", index=False)
print(res_all.to_string(index=False))

for (jdk, ver, mode, tgt), grp in df.groupby(["jdk", "version", "mode", "target"]):
    fig, ax = plt.subplots(figsize=(6.5, 4.0))
    hi = np.percentile(np.concatenate([grp["d0"], grp["d1"]]), 98.5)
    lo = np.percentile(np.concatenate([grp["d0"], grp["d1"]]), 0.5)
    d0_sub = grp["d0"][(grp["d0"] >= lo) & (grp["d0"] <= hi)]
    d1_sub = grp["d1"][(grp["d1"] >= lo) & (grp["d1"] <= hi)]
    ax.hist(d0_sub, bins=60, density=True, alpha=0.45, color="#1f77b4", label=f"D0 Mean={grp['d0'].mean():.1f} ns")
    ax.hist(d1_sub, bins=60, density=True, alpha=0.45, color="#d62728", label=f"D1 Mean={grp['d1'].mean():.1f} ns")
    ax.axvline(grp["d0"].mean(), color="#1f77b4", linestyle="--", linewidth=1.5)
    ax.axvline(grp["d1"].mean(), color="#d62728", linestyle="--", linewidth=1.5)
    ax.set_title(f"JDK {jdk} | BC v{ver} | {mode} | {tgt} (batch={get_batch_size(mode, tgt)})")
    ax.set_xlabel("Batch Execution Time (ns)")
    ax.set_ylabel("Density")
    ax.legend(loc="upper right")
    plt.tight_layout()
    plt.savefig(f"{out_dir}/figures/dist_jdk{jdk}_{ver}_{mode}_{tgt}.png", dpi=300)
    plt.close()

traj_df = pd.DataFrame(traj_rows)
fig, ax = plt.subplots(figsize=(7.5, 4.5))
for (jdk, ver, mode, tgt), tgrp in traj_df[(traj_df["jdk"].astype(str) == "21") & (traj_df["mode"] == "C2") & (traj_df["target"].isin(["modQ", "mod3", "decaps"]))].groupby(["jdk", "version", "mode", "target"]):
    ax.plot(tgrp["n_total"], tgrp["abs_t_cluster"], label=f"v{ver} {tgt}")
ax.axhline(4.5, color="black", linestyle="--", label="Threshold |t|=4.5")
ax.set_xlabel("Total Batch Traces per Class (n)")
ax.set_ylabel("|t_cluster(n)|")
ax.set_title("Sequential Detection Trajectories (OpenJDK 21 C2)")
ax.legend()
plt.tight_layout()
plt.savefig(f"{out_dir}/figures/fig6_trajectories.png", dpi=300)
plt.close()

cjdk = res_all[(res_all["mode"] == "C2") & (res_all["target"] == "mod3")].sort_values(["version", "jdk"])
if len(cjdk) > 0:
    fig, ax = plt.subplots(figsize=(7.0, 4.0))
    y_pos = np.arange(len(cjdk))
    labels = [f"JDK {r.jdk} (v{r.version})" for r in cjdk.itertuples()]
    ax.errorbar(cjdk["delta_batch_ns"], y_pos, xerr=[cjdk["delta_batch_ns"] - cjdk["ci95_batch_low"], cjdk["ci95_batch_high"] - cjdk["delta_batch_ns"]], fmt="o", capsize=4)
    ax.axvline(0, color="black", linestyle="--")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels)
    ax.set_xlabel("Mean Batch Timing Difference Δ (ns) with 95% CI")
    ax.set_title("Cross-JDK C2 mod3 Timing Comparison")
    plt.tight_layout()
    plt.savefig(f"{out_dir}/figures/fig7_cross_jdk.png", dpi=300)
    plt.close()
