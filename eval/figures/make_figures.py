#!/usr/bin/env python3
"""Regenerate evaluation figures from measured JSON results.

This replaces the previous workflow in which every number was hardcoded.
It reads the JSON emitted by the Chronos benchmark binaries under
eval/results/ and writes figures + a machine-readable summary.

Inputs (produced by eval/run.sh):
  eval/results/classification.json   (kernel/ebpf/test/bench_core)
  eval/results/interception.json     (kernel/ebpf/test/bench_e2e)
  eval/results/components.json       (go/cmd/chronosbench)
  eval/results/simulator-full.json   (eval/simulators, full-file encryption)
  eval/results/simulator-stride.json (eval/simulators, intermittent stride)

Outputs:
  eval/results/measured_summary.json
  eval/results/figures/fig_components.pdf
  eval/results/figures/fig_interception.pdf
  eval/results/figures/fig_simulator.pdf
"""

import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.normpath(os.path.join(HERE, "..", "results"))
FIGDIR = os.path.join(RESULTS, "figures")

C_BLUE = "#4C78A8"
C_ORANGE = "#F58518"
C_RED = "#D62728"
C_GREEN = "#54A24B"
C_SLATE = "#7F7F7F"
C_TEAL = "#2B908F"

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Helvetica", "Arial"],
    "font.size": 8.5,
    "axes.titlesize": 8.5,
    "axes.labelsize": 8.5,
    "xtick.labelsize": 7.8,
    "ytick.labelsize": 7.8,
    "axes.linewidth": 0.75,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})


def load(name):
    path = os.path.join(RESULTS, name)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def style_ax(ax, grid_axis="x"):
    ax.set_axisbelow(True)
    if grid_axis:
        ax.grid(axis=grid_axis, linestyle="--", alpha=0.45, color="#B0B0B0")
    for s in ("top", "right", "bottom", "left"):
        ax.spines[s].set_visible(True)
        ax.spines[s].set_linewidth(0.75)
        ax.spines[s].set_color("#222222")
    ax.tick_params(direction="in", length=3, width=0.7)


def ns_to_us(v):
    return v / 1000.0


def fig_components(comp, cls):
    rows = []
    if cls:
        r = cls["results"]
        rows.append(("Entropy compute (64 B)", ns_to_us(r["entropy_compute_64B"]["ns_per_op"]), C_TEAL))
        rows.append(("Magic delta (16 B)", ns_to_us(r["magic_delta_16B"]["ns_per_op"]), C_TEAL))
        rows.append(("log2 fixed-point", ns_to_us(r["log2_fixed"]["ns_per_op"]), C_TEAL))
    if comp:
        r = comp["results"]
        rows.append(("Ringbuf decode", ns_to_us(r["ringbuf_decode"]["ns_per_op"]), C_BLUE))
        rows.append(("BLAKE3 hash 4 KiB", ns_to_us(r["blake3_hash_4KiB"]["ns_per_op"]), C_ORANGE))
        rows.append(("BLAKE3 verify 4 KiB", ns_to_us(r["blake3_verify_4KiB"]["ns_per_op"]), C_ORANGE))
        rows.append(("Surgical pwrite64 4 KiB", ns_to_us(r["splice_pwrite_4KiB"]["ns_per_op"]), C_RED))

    if not rows:
        print("[figures] no component data, skipping fig_components", file=sys.stderr)
        return None

    rows.sort(key=lambda x: x[1])
    labels = [r[0] for r in rows]
    vals = [r[1] for r in rows]
    colors = [r[2] for r in rows]

    fig, ax = plt.subplots(figsize=(6.6, 0.42 * len(rows) + 1.0))
    bars = ax.barh(range(len(rows)), vals, color=colors, edgecolor="black", linewidth=0.6)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(labels)
    ax.set_xscale("log")
    ax.set_xlabel("Measured latency per operation (µs, log scale)")
    ax.set_title("Chronos measured component latency (this host)")
    style_ax(ax, "x")
    for b, v in zip(bars, vals):
        ax.text(v * 1.12, b.get_y() + b.get_height() / 2, f"{v:.3g} µs",
                va="center", fontsize=7.2)
    ax.set_xlim(min(vals) * 0.5, max(vals) * 8)
    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig_components.pdf")
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def fig_interception(ic):
    if not ic:
        print("[figures] no interception data, skipping fig_interception", file=sys.stderr)
        return None

    w = ic["write_latency_ns"]
    d = ic["detect_latency_ns"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.6, 2.6))

    cats = ["p50", "p99"]
    base = [w["baseline_p50"] / 1e3, w["baseline_p99"] / 1e3]
    chro = [w["chronos_p50"] / 1e3, w["chronos_p99"] / 1e3]
    x = range(len(cats))
    bw = 0.36
    ax1.bar([i - bw / 2 for i in x], base, width=bw, label="Baseline",
            color=C_BLUE, edgecolor="black", linewidth=0.6, hatch="///")
    ax1.bar([i + bw / 2 for i in x], chro, width=bw, label="Chronos attached",
            color=C_RED, edgecolor="black", linewidth=0.6)
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(cats)
    ax1.set_ylabel("pwrite64 latency (µs)")
    ax1.set_title(f"(a) Instrumented write latency (+{w['p99_overhead_pct']:.1f}% p99)")
    ax1.legend(frameon=False, fontsize=7.4)
    style_ax(ax1, "y")

    dvals = [d["mean"] / 1e3, d["p50"] / 1e3, d["p99"] / 1e3]
    dlbl = ["mean", "p50", "p99"]
    bars = ax2.bar(dlbl, dvals, color=C_GREEN, edgecolor="black", linewidth=0.6)
    ax2.set_ylabel("Probe → ringbuf delivery (µs)")
    ax2.set_title(f"(b) Descriptor delivery ({ic['captured']} captured, "
                  f"{ic['missing']} missed)")
    style_ax(ax2, "y")
    for b, v in zip(bars, dvals):
        ax2.text(b.get_x() + b.get_width() / 2, v, f"{v:.2f}",
                 ha="center", va="bottom", fontsize=7.2)

    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig_interception.pdf")
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def fig_simulator(full, stride):
    if not full and not stride:
        print("[figures] no simulator data, skipping fig_simulator", file=sys.stderr)
        return None

    labels = []
    p50 = []
    p99 = []
    tp = []
    colors = []
    if full:
        f = full["result"] if "result" in full else full
        labels.append("Full-file\nencryption")
        p50.append(f["latency_p50_ns"] / 1e3)
        p99.append(f["latency_p99_ns"] / 1e3)
        tp.append(f["throughput_mb_per_sec"])
        colors.append(C_RED)
    if stride:
        s = stride["result"] if "result" in stride else stride
        labels.append("Intermittent\nstride S=%d" % s.get("stride", "?"))
        p50.append(s["latency_p50_ns"] / 1e3)
        p99.append(s["latency_p99_ns"] / 1e3)
        tp.append(s["throughput_mb_per_sec"])
        colors.append(C_ORANGE)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.6, 2.6))

    x = range(len(labels))
    bw = 0.36
    ax1.bar([i - bw/2 for i in x], p50, width=bw, label="p50",
            color=colors, edgecolor="black", linewidth=0.6)
    ax1.bar([i + bw/2 for i in x], p99, width=bw, label="p99",
            color=colors, edgecolor="black", linewidth=0.6, alpha=0.55)
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(labels, fontsize=7.4)
    ax1.set_ylabel("Per-file encryption latency (µs)")
    ax1.set_title("(a) Simulator per-file latency")
    ax1.legend(frameon=False, fontsize=7.2)
    style_ax(ax1, "y")

    bars = ax2.bar(labels, tp, color=colors, edgecolor="black", linewidth=0.6)
    ax2.set_ylabel("Encryption throughput (MiB/s)")
    ax2.set_title("(b) Simulator throughput")
    style_ax(ax2, "y")
    for b, v in zip(bars, tp):
        ax2.text(b.get_x() + b.get_width()/2, v, f"{v:.1f}",
                 ha="center", va="bottom", fontsize=7.2)

    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig_simulator.pdf")
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def main():
    os.makedirs(FIGDIR, exist_ok=True)
    comp = load("components.json")
    cls = load("classification.json")
    ic = load("interception.json")
    sim_full = load("simulator-full.json")
    sim_stride = load("simulator-stride.json")

    summary = {
        "note": "Measured on the current host. These numbers cover only the "
                "components implemented in this repository; they are not the "
                "paper's end-to-end containment claims.",
        "environment": {},
        "measurements": {},
        "figures": [],
    }

    for src in (comp, cls, ic):
        if src:
            summary["environment"].update({
                k: src.get(k) for k in ("kernel", "machine", "go_version")
                if src.get(k)
            })
            break

    if comp:
        summary["measurements"]["components_ns"] = {
            k: round(v.get("ns_per_op", 0), 2)
            for k, v in comp["results"].items()
        }
    if cls:
        summary["measurements"]["classification_ns"] = {
            k: round(v.get("ns_per_op", 0), 2)
            for k, v in cls["results"].items()
        }
    if ic:
        summary["measurements"]["interception"] = {
            "samples": ic["samples"],
            "captured": ic["captured"],
            "missing": ic["missing"],
            "write_baseline_p99_ns": ic["write_latency_ns"]["baseline_p99"],
            "write_chronos_p99_ns": ic["write_latency_ns"]["chronos_p99"],
            "p99_overhead_pct": ic["write_latency_ns"]["p99_overhead_pct"],
            "delivery_mean_ns": round(ic["detect_latency_ns"]["mean"], 1),
            "delivery_p99_ns": ic["detect_latency_ns"]["p99"],
        }

    if sim_full:
        summary["measurements"]["simulator_full"] = {
            "pattern": sim_full.get("pattern"),
            "stride": sim_full.get("stride"),
            "files": sim_full.get("file_count"),
            "size_bytes": sim_full.get("file_size_bytes"),
            "throughput_mbps": round(sim_full.get("throughput_mb_per_sec", 0), 2),
            "latency_p50_us": round(sim_full.get("latency_p50_ns", 0) / 1e3, 2),
            "latency_p99_us": round(sim_full.get("latency_p99_ns", 0) / 1e3, 2),
        }
    if sim_stride:
        summary["measurements"]["simulator_stride"] = {
            "pattern": sim_stride.get("pattern"),
            "stride": sim_stride.get("stride"),
            "files": sim_stride.get("file_count"),
            "size_bytes": sim_stride.get("file_size_bytes"),
            "throughput_mbps": round(sim_stride.get("throughput_mb_per_sec", 0), 2),
            "latency_p50_us": round(sim_stride.get("latency_p50_ns", 0) / 1e3, 2),
            "latency_p99_us": round(sim_stride.get("latency_p99_ns", 0) / 1e3, 2),
        }

    for fn, src in ((fig_components, (comp, cls)),
                    (fig_interception, (ic,)),
                    (fig_simulator, (sim_full, sim_stride))):
        try:
            out = fn(*src)
            if out:
                summary["figures"].append(os.path.relpath(out, RESULTS))
                print(f"[figures] wrote {out}")
        except Exception as e:  # noqa: BLE001
            print(f"[figures] {fn.__name__} failed: {e}", file=sys.stderr)

    sp = os.path.join(RESULTS, "measured_summary.json")
    with open(sp, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"[figures] wrote {sp}")


if __name__ == "__main__":
    main()
