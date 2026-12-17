#!/usr/bin/env python3
"""plot.py — EXP-001 figures from the processed CSVs (no hand-typed numbers).

Usage (repo root): .venv/bin/python eval/scripts/plot.py
Writes eval/figures/<ID>.png (300 dpi), .svg and .csv:
  V1 verify gas vs N · V2 where the gas goes · V3 prover time · V4 holder update vs N ·
  V5 trade-off map · V7 cost per verification · V8 full-presentation scaling
V6 (Hardhat vs Hoodi) needs the Hoodi run and is not drawn.
Colours: the accumulator designs (S4, S5) carry the accent (blue); baselines are greys with
distinct markers; every series is direct-labelled. Validated palette slots (dataviz reference).
"""
import csv
import json
import subprocess
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
EVAL = REPO / "eval"
PROC = EVAL / "data" / "processed"
FIG = EVAL / "figures"

INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e6e5e1", "#fcfcfb"
STYLE = {
    "S1": {"color": "#3d3c39", "marker": "o", "ls": "-", "label": "S1 Merkle, revealed ID"},
    "S2": {"color": "#8f8d87", "marker": "s", "ls": "-", "label": "S2 KZG, revealed ID"},
    "S3": {"color": "#6b6a66", "marker": "^", "ls": "-", "label": "S3 Merkle + Groth16"},
    "S4": {"color": "#2a78d6", "marker": "D", "ls": "-", "label": "S4 Accumulator proof"},
    "S5": {"color": "#184f95", "marker": "D", "ls": "--", "label": "S5 Accumulator + BBS (L=2)"},
    "S6": {"color": "#a9a7a1", "marker": "v", "ls": "--", "label": "S6 Groth16 presentation (L=2)"},
}
SEGMENTS = [("base", "21,000 base", "#2a78d6"), ("calldata", "calldata (M3)", "#eb6834"), ("precompile", "precompiles (M2)", "#1baf7a"),
            ("remainder", "execution remainder (M4)", "#eda100"), ("floor", "EIP-7623 floor top-up", "#e87ba4")]
PRICE_RAMP = ["#86b6ef", "#3987e5", "#184f95"]

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": INK2, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
    "text.parse_math": False, "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
})
thousands = FuncFormatter(lambda v, _: f"{v:,.0f}")
plain_log = FuncFormatter(lambda v, _: f"{v:,.0f}" if v >= 1 else f"{v:g}")


def log_axis(axis):
    axis.set_major_formatter(plain_log)
    axis.set_minor_formatter(FuncFormatter(lambda v, _: ""))


def rows(name):
    return list(csv.DictReader(open(PROC / name)))


def key(sut, L=""):
    return f"{sut} (L={L})" if L else sut


def source_line(fig):
    commit = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=REPO, text=True).strip()
    dirty = "-dirty" if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=REPO, text=True).strip() else ""
    man = json.loads((EVAL / "reports" / "manifest.json").read_text())
    fig.text(0.01, 0.01, f"Source: Hardhat (Prague; EIP-2537 and EIP-196/197 precompiles), commit {commit}{dirty}, {man['generated_utc'][:10]}, {man['cpu']}. EXP-001.",
             fontsize=6.5, color=INK2, ha="left", va="bottom")


def save(fig, name, data):
    FIG.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG / f"{name}.png", dpi=300)
    fig.savefig(FIG / f"{name}.svg")
    with open(FIG / f"{name}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for d in data for k in d)))
        w.writeheader()
        w.writerows(data)
    plt.close(fig)


def title(ax, text, sub=None):
    ax.set_title(text, loc="left", fontsize=10, color=INK, fontweight="bold", pad=16 if sub else 6)
    if sub:
        ax.text(0, 1.015, sub, transform=ax.transAxes, fontsize=7.5, color=INK2, va="bottom")


def verify_table():
    return {(r["design"], int(r["N"])): float(r["M1_median_gas"]) for r in rows("verify_summary.csv") if r["state"] == "seeded"}


def v1():
    by = verify_table()
    ns = sorted({n for _, n in by})
    series = [("S1", "S1"), ("S2", "S2"), ("S3", "S3"), ("S4", "S4"), ("S5", "S5 (L=2)"), ("S6", "S6 (L=2)")]
    fig, ax = plt.subplots(figsize=(7.2, 5.0))
    out = []
    ends = []
    for s, d in series:
        ys = [by[(d, n)] for n in ns]
        st = STYLE[s]
        ax.plot(range(len(ns)), ys, color=st["color"], ls=st["ls"], lw=2, marker=st["marker"], ms=6, mec=SURFACE, mew=1.2, label=st["label"], zorder=3)
        ends.append([ys[-1], ys[-1], f"{st['label'].split(' ')[0]} {ys[-1]:,.0f}"])
        out += [{"design": d, "N": n, "M1_median_gas": y} for n, y in zip(ns, ys)]
    ends.sort()
    for i in range(1, len(ends)):  # keep end labels at least 13k gas apart
        ends[i][1] = max(ends[i][1], ends[i - 1][1] + 13_000)
    for y, ly, text in ends:
        ax.annotate(text, (len(ns) - 1, y), xytext=(len(ns) - 0.82, ly), textcoords="data", va="center", fontsize=7.5, color=INK)
    floor = 21_000 + 202_212
    ax.axhline(floor, color="#2a78d6", ls=(0, (4, 3)), lw=1)
    ax.text(2, floor - 14000, "S4 floor 223,212 (21,000 + EIP-2537 prices)", fontsize=7, color=INK2, ha="center")
    ax.axhline(21_000, color=INK2, ls=":", lw=1)
    ax.text(2, 9_000, "21,000 transaction base", fontsize=7, color=INK2, ha="center")
    ax.set_xticks(range(len(ns)), [f"{n:,}" for n in ns])
    ax.set_xlim(-0.3, len(ns) + 0.5)
    ax.set_ylim(0, 450_000)
    ax.yaxis.set_major_formatter(thousands)
    ax.set_xlabel("Revoked handles N")
    ax.set_ylabel("Verify transaction gas (M1, median of 10)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.13), frameon=False, fontsize=7.5, ncol=3)
    gap = max((by[("S4", n)] - by[("S3", n)]) / by[("S3", n)] for n in ns)
    title(ax, f"Accumulator proof verifies within {gap:.1%} of Merkle + Groth16 at every N",
          "S1-S4 prove revocation status only; S5 and S6 prove a full credential presentation (dashed)")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    source_line(fig)
    save(fig, "V1_verify_gas_vs_N", out)


def v2(n=1024):
    data = {r["design"]: r for r in rows("verify_summary.csv") if r["state"] == "seeded" and int(r["N"]) == n}
    order = ["S1", "S2", "S3", "S4", "S4-plain", "S6 (L=2)", "S5 (L=2)", "S5-plain (L=2)"]
    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    out = []
    for i, d in enumerate(order):
        r = data[d]
        m1, cd, pc, rem = (float(r[k]) for k in ("M1_median_gas", "M3_calldata_median_gas", "M2_precompile_gas", "M4_exec_remainder_median_gas"))
        std = 21_000 + cd + pc + rem
        parts = {"base": 21_000, "calldata": cd, "precompile": pc, "remainder": rem, "floor": max(0.0, m1 - std) if float(r["floor_binds_share"]) > 0.5 else 0.0}
        left = 0
        for k, _, c in SEGMENTS:
            if parts[k] > 0:
                ax.barh(i, parts[k], left=left, color=c, height=0.62, edgecolor=SURFACE, linewidth=2)
                if parts[k] >= 18000:
                    ax.text(left + parts[k] / 2, i, f"{parts[k]:,.0f}", ha="center", va="center", fontsize=6.5, color=INK)
                left += parts[k]
        ax.text(left + 3000, i, f"{m1:,.0f}", va="center", fontsize=7.5, color=INK, fontweight="bold")
        out.append({"design": d, "N": n, **parts, "M1_median_gas": m1})
    ax.set_yticks(range(len(order)), order)
    ax.invert_yaxis()
    ax.set_xlim(0, 520_000)
    ax.xaxis.set_major_formatter(thousands)
    ax.set_xlabel(f"Gas per verify transaction at N = {n:,} (medians; segments sum to M1)")
    ax.grid(axis="y", visible=False)
    ax.axhline(4.5, color=INK2, lw=0.6)
    ax.text(515_000, 4.65, "full presentation", ha="right", fontsize=7, color=INK2)
    ax.text(515_000, 4.35, "revocation only", ha="right", va="bottom", fontsize=7, color=INK2)
    ax.legend([plt.Rectangle((0, 0), 1, 1, color=c) for _, _, c in SEGMENTS], [l for _, l, _ in SEGMENTS], ncol=3, fontsize=7, frameon=False,
              loc="upper center", bbox_to_anchor=(0.5, -0.14))
    extra = float(data["S4-plain"]["M1_median_gas"]) - float(data["S4"]["M1_median_gas"])
    title(ax, f"Precompiles dominate; plain Solidity adds {extra:,.0f} gas to S4",
          "-plain rows: same protocol and contract logic, without the scratch-buffer encoding")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    source_line(fig)
    save(fig, "V2_gas_breakdown", out)


def timing(metric, platform="laptop JS (Node)"):
    return [r for r in rows("timing_summary.csv") if r["metric"] == metric and r["platform"] == platform]


def v3():
    t = timing("M7_prover")
    items = [("S4", r, "S4") for r in t if r["sut"] == "S4"]
    items += [(f"S5 L={r['L']}", r, "S5") for r in sorted((r for r in t if r["sut"] == "S5"), key=lambda r: int(r["L"]))]
    items += [(f"S3 depth {r['depth']} (N={int(r['N']):,})", r, "S3") for r in sorted((r for r in t if r["sut"] == "S3"), key=lambda r: int(r["N"]))]
    items += [(f"S6 L={r['L']} (depth 12)", r, "S6") for r in sorted((r for r in t if r["sut"] == "S6"), key=lambda r: int(r["L"]))]
    fig, ax = plt.subplots(figsize=(7.2, 4.0))
    out = []
    for i, (lab, r, s) in enumerate(items):
        med, q1, q3 = float(r["median_ms"]), float(r["q1_ms"]), float(r["q3_ms"])
        ax.plot([q1, q3], [i, i], color=STYLE[s]["color"], lw=2)
        ax.plot(med, i, marker=STYLE[s]["marker"], color=STYLE[s]["color"], ms=7, mec=SURFACE, mew=1.2)
        ax.text(q3 * 1.12, i, f"{med:,.1f} ms", va="center", fontsize=7, color=INK)
        out.append({"label": lab, "median_ms": med, "q1_ms": q1, "q3_ms": q3, "cv": r["cv"], "cpu": r["cpu"]})
    ax.set_yticks(range(len(items)), [i[0] for i in items])
    ax.invert_yaxis()
    ax.set_xscale("log")
    log_axis(ax.xaxis)
    ax.set_xlim(5, 5000)
    for x in (100, 1000):
        ax.axvline(x, color=INK2, ls=":", lw=0.8)
    ax.set_xlabel("Prover time per proof, ms (median and IQR of 30 runs; log scale)")
    ax.grid(axis="y", visible=False)
    s4 = float(next(r for r in t if r["sut"] == "S4")["median_ms"])
    s3 = [float(r["median_ms"]) for r in t if r["sut"] == "S3"]
    title(ax, f"The accumulator prover is {min(s3) / s4:.0f}-{max(s3) / s4:.0f}x faster than Groth16 in JS",
          "S4/S5 @noble/curves; S3/S6 snarkjs fullProve with witness generation; same laptop; native not measured")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    source_line(fig)
    save(fig, "V3_prover_time", out)


def v4():
    t = timing("M8_holder_update")
    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    out = []
    lines = [("S1", "after_one_revocation", "S1 rebuild (keccak tree)"), ("S3", "after_one_revocation", "S3 rebuild (Poseidon tree)"),
             ("S4", "after_one_revocation", "S4 incremental (O(1))"), ("S4", "full_recompute", "S4 full recompute (O(N) + MSM)")]
    for s, mode, lab in lines:
        pts = sorted(((int(r["N"]), float(r["median_ms"])) for r in t if r["sut"] == s and r["mode"] == mode))
        st = STYLE[s]
        ax.plot([p[0] for p in pts], [p[1] for p in pts], color=st["color"], ls="--" if mode == "full_recompute" else "-", lw=2,
                marker=st["marker"], ms=6, mec=SURFACE, mew=1.2)
        ax.annotate(lab, (pts[-1][0], pts[-1][1]), xytext=(8, 0), textcoords="offset points", va="center", fontsize=7, color=INK)
        out += [{"design": s, "mode": mode, "N": n, "median_ms": v} for n, v in pts]
    ax.set_xscale("log")
    ax.set_yscale("log")
    log_axis(ax.xaxis)
    log_axis(ax.yaxis)
    ax.set_xlim(0.8, 60_000)
    ax.set_xlabel("Revoked handles N (log)")
    ax.set_ylabel("Holder update time, ms (median of 30; log)")
    h3 = max(r for r in out if r["design"] == "S3" and r["N"] == 4094)["median_ms"] if any(r["design"] == "S3" and r["N"] == 4094 for r in out) else None
    h4 = next(r["median_ms"] for r in out if r["design"] == "S4" and r["mode"] == "after_one_revocation" and r["N"] == 4094)
    title(ax, f"S4 holders update in constant time: {h3 / h4:,.0f}x faster than S3 at N = 4,094",
          "laptop JS; S1/S3 holders rebuild the tree from the revocation list; S4 holders apply w' = C + (r - a) w")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    source_line(fig)
    save(fig, "V4_holder_update", out)


def v5(n=1024):
    by = verify_table()
    t = {(r["sut"], r["L"]): float(r["median_ms"]) for r in timing("M7_prover") if r["sut"] != "S3" or int(r["N"]) == n}
    pts = [("S3", "S3", by[("S3", n)], t[("S3", "")]), ("S4", "S4", by[("S4", n)], t[("S4", "")]),
           ("S5", "S5 (L=2)", by[("S5 (L=2)", n)], t[("S5", "2")]), ("S6", "S6 (L=2)", by[("S6 (L=2)", n)], t[("S6", "2")])]
    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    for s, lab, gas, ms in pts:
        ax.plot(ms, gas, marker=STYLE[s]["marker"], color=STYLE[s]["color"], ms=9, mec=SURFACE, mew=1.5, ls="none")
        off = {"S3": (-10, -26), "S6": (-10, 14)}.get(s, (9, -4))
        ax.annotate(f"{lab}\n{gas:,.0f} gas, {ms:,.0f} ms", (ms, gas), xytext=off, textcoords="offset points", fontsize=7, color=INK,
                    ha="right" if s in ("S3", "S6") else "left")
    xs = sorted(p[3] for p in pts)
    ys = sorted(p[2] for p in pts)
    ax.axvline((xs[1] + xs[2]) / 2, color=INK2, ls=":", lw=0.8)
    ax.axhline((ys[1] + ys[2]) / 2, color=INK2, ls=":", lw=0.8)
    ax.set_xscale("log")
    log_axis(ax.xaxis)
    ax.set_xlim(10, 3000)
    ax.set_ylim(0, 450_000)
    ax.yaxis.set_major_formatter(thousands)
    ax.set_xlabel("Prover time, ms (JS laptop, log)")
    ax.set_ylabel(f"Verify gas at N = {n:,}")
    title(ax, "Pairing designs trade verifier gas for prover time", "quadrant lines at the medians; S3/S4 revocation only, S5/S6 full presentation")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    source_line(fig)
    save(fig, "V5_tradeoff", [{"design": p[1], "gas": p[2], "prover_ms": p[3]} for p in pts])


def v7(n=1024):
    data = [r for r in rows("cost_usd.csv") if int(r["N"]) == n and r["design"] in ("S1", "S2", "S3", "S4", "S5 (L=2)", "S6 (L=2)")]
    designs = ["S1", "S2", "S3", "S4", "S6 (L=2)", "S5 (L=2)"]
    prices = sorted({float(r["gas_price_gwei"]) for r in data})
    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    w = 0.26
    for j, gw in enumerate(prices):
        for i, d in enumerate(designs):
            v = next(float(r["usd_per_verification"]) for r in data if r["design"] == d and float(r["gas_price_gwei"]) == gw)
            ax.bar(i + (j - 1) * w, v, width=w - 0.03, color=PRICE_RAMP[j], label=f"{gw:g} gwei" if i == 0 else None)
            if gw == prices[-1]:
                ax.text(i + (j - 1) * w, v, f"${v:.2f}", ha="center", va="bottom", fontsize=6.5, color=INK)
    ax.set_xticks(range(len(designs)), designs)
    ax.set_ylabel("USD per verification (M12)")
    ax.legend(frameon=False, fontsize=7.5, title="gas price", title_fontsize=7.5)
    ax.grid(axis="x", visible=False)
    ax.axvline(3.5, color=INK2, lw=0.6)
    eth = data[0]["eth_price_usd"]
    s4 = next(float(r["usd_per_verification"]) for r in data if r["design"] == "S4" and float(r["gas_price_gwei"]) == prices[-1])
    title(ax, f"At {prices[-1]:g} gwei a private revocation check (S4) costs ${s4:.2f}",
          f"ETH = ${float(eth):,.0f} (fixed assumption, eval/config/cost.json), N = {n:,}; right of the line: full presentation")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    source_line(fig)
    save(fig, "V7_cost_usd", data)


def v8(n=1024):
    by = verify_table()
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    out = []
    for s in ("S5", "S6"):
        ys = [by[(f"{s} (L={L})", n)] for L in (2, 5, 10)]
        st = STYLE[s]
        ax.plot([2, 5, 10], ys, color=st["color"], ls="-", lw=2, marker=st["marker"], ms=7, mec=SURFACE, mew=1.2)
        lab = "S5 Accumulator + BBS" if s == "S5" else "S6 Groth16 presentation"
        ax.annotate(f"{lab}\n{ys[-1]:,.0f}", (10, ys[-1]), xytext=(8, 0), textcoords="offset points", va="center", fontsize=7.5, color=INK)
        out += [{"design": s, "L": L, "M1_median_gas": y} for L, y in zip((2, 5, 10), ys)]
    ax.set_xticks([2, 5, 10])
    ax.set_xlim(1.5, 13.5)
    ax.set_ylim(0, 520_000)
    ax.yaxis.set_major_formatter(thousands)
    ax.set_xlabel("Signed messages in the credential (L)")
    ax.set_ylabel(f"Verify gas at N = {n:,}")
    per = (by[("S5 (L=10)", n)] - by[("S5 (L=2)", n)]) / 8
    title(ax, f"BBS presentation gas grows {per:,.0f} per message; Groth16 stays flat", "full-presentation scope only")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    source_line(fig)
    save(fig, "V8_presentation_scaling", out)


def main():
    v1()
    v2()
    v7()
    v8()
    if (PROC / "timing_summary.csv").exists() and (PROC / "timing_summary.csv").stat().st_size:
        v3()
        v4()
        v5()
    print(f"figures written to {FIG.relative_to(REPO)}")


if __name__ == "__main__":
    main()
