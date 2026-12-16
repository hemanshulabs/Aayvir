"""Headless Matplotlib figures shared by the report and operator views."""
from collections import Counter
from functools import lru_cache
from io import BytesIO
from threading import RLock

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.figure import Figure
from matplotlib.patches import FancyBboxPatch
from matplotlib.ticker import MaxNLocator

THEMES = {
    "light": {
        "ink": "#111113",
        "muted": "#6b6e76",
        "grid": "#ecece9",
        "surface": "#ffffff",
        "box_bg": "#f7f7f5",
        "box_border": "#e4e4e0",
        "line_blue": "#2563eb",
        "arrow": "#8b8e95",
        "states": {"Safe": "#16a34a", "Critical": "#dc2626", "Unverified": "#71717a"},
        "tints": {"Safe": "#f0fdf4", "Critical": "#fef2f2", "Unverified": "#f4f4f5"},
        "cmap": LinearSegmentedColormap.from_list("aayvir_light", ["#f4f4f5", "#bfdbfe", "#3b82f6", "#1d4ed8"]),
    },
    "dark": {
        "ink": "#f4f4f5",
        "muted": "#8e9098",
        "grid": "#1e1f24",
        "surface": "#09090b",
        "box_bg": "#111114",
        "box_border": "#27272a",
        "line_blue": "#60a5fa",
        "arrow": "#71717a",
        "states": {"Safe": "#22c55e", "Critical": "#ef4444", "Unverified": "#a1a1aa"},
        "tints": {"Safe": "#0d2617", "Critical": "#2b1215", "Unverified": "#18181b"},
        "cmap": LinearSegmentedColormap.from_list("aayvir_dark", ["#18181b", "#1e3a8a", "#3b82f6", "#93c5fd"]),
    },
}
LOCK = RLock()


def name(key):
    return {
        "ddos": "DDoS",
        "dos": "DoS",
        "unknown": "Unclassified",
        "reconnaissance_scanning": "Reconnaissance",
    }.get(key, key.replace("_", " ").title())


def chart(kind, events, theme="light"):
    resolved = "dark" if theme == "dark" else "light"
    series = tuple((e["time"][:16], e["attack"], e["severity"], e["state"], e["confidence"]) for e in events)
    with LOCK:
        return _render(kind, series, resolved)


@lru_cache(maxsize=48)
def _render(kind, series, theme="light"):
    pal = THEMES["dark" if theme == "dark" else "light"]
    ink = pal["ink"]
    muted = pal["muted"]
    grid = pal["grid"]
    surface = pal["surface"]
    states = pal["states"]
    tints = pal["tints"]
    line_blue = pal["line_blue"]

    fig = Figure(figsize=(6.4, 3.5), dpi=140, facecolor=surface, layout="constrained")
    canvas = FigureCanvasAgg(fig)
    ax = fig.subplots()
    ax.set_facecolor(surface)
    ax.spines[:].set_visible(False)
    ax.tick_params(colors=muted, labelsize=9.5, length=0, pad=7)
    ax.set_axisbelow(True)
    counts = Counter(r[3] for r in series)

    if not series:
        ax.axis("off")
        ax.add_patch(
            FancyBboxPatch(
                (0.16, 0.34), 0.68, 0.32,
                boxstyle="round,pad=0.02,rounding_size=0.04",
                fc=pal["box_bg"], ec=pal["box_border"], lw=1.0,
            )
        )
        ax.text(0.5, 0.52, "No recorded tests in this window", ha="center", va="center", color=ink, fontsize=11, weight="bold")
        ax.text(0.5, 0.43, "Run a simulation sample or scenario to populate telemetry.", ha="center", va="center", color=muted, fontsize=9.5)
    elif kind == "safety":
        total = len(series)
        values = [counts[k] for k in states]
        ax.pie(
            values,
            colors=list(states.values()),
            startangle=90,
            counterclock=False,
            wedgeprops=dict(width=0.22, edgecolor=surface, linewidth=2.5),
        )
        ax.text(0, 0.06, str(total), fontsize=27, color=ink, ha="center", va="center", weight="bold")
        ax.text(0, -0.22, "recorded tests", fontsize=9.5, color=muted, ha="center", va="center")
        ax.set_xlim(-1.15, 2.85)
        for i, (state, color) in enumerate(states.items()):
            y = 0.48 - i * 0.48
            count = counts[state]
            share = f"{(100 * count / total):.0f}%"
            ax.scatter(1.22, y, s=75, color=color)
            ax.text(1.36, y, state, va="center", color=ink, fontsize=10.5, weight="medium")
            ax.text(2.42, y, str(count), ha="right", va="center", weight="bold", color=color, fontsize=11.5)
            ax.text(2.80, y, share, ha="right", va="center", color=muted, fontsize=9.5)
    elif kind == "scores":
        recent = series[:30][::-1]
        x = list(range(1, len(recent) + 1))
        scores = [r[4] * 100 for r in recent]
        ax.plot(x, scores, color=line_blue, lw=1.8, alpha=0.88, zorder=2)
        ax.fill_between(x, scores, color=line_blue, alpha=0.09, zorder=1)
        ax.scatter(
            x, scores, s=42,
            color=[states[r[3]] for r in recent],
            edgecolors=surface, linewidths=1.1, zorder=3,
        )
        for state, color in states.items():
            ax.scatter([], [], s=38, color=color, label=state)
        ax.set_ylim(-5, 106)
        ax.set_xlim(0.4, len(x) + 0.6)
        ax.set_yticks(range(0, 101, 25), [f"{n}%" for n in range(0, 101, 25)])
        ax.set_xticks(x[::max(1, len(x) // 6)])
        ax.grid(axis="y", color=grid, lw=0.9)
        ax.set_xlabel("Recent tests (oldest to newest)", color=muted, labelpad=8, fontsize=9.5)
        ax.legend(loc="lower left", bbox_to_anchor=(0, 1.01), ncol=3, frameon=False, labelcolor=ink, fontsize=9.5, handletextpad=0.4)
    elif kind == "activity":
        ordered = series[::-1]
        for state, color in states.items():
            values = [0]
            for row in ordered:
                values.append(values[-1] + int(row[3] == state))
            ax.step(range(len(values)), values, where="post", lw=2.1, color=color, label=state)
            ax.scatter(len(ordered), values[-1], color=color, s=30, zorder=3, edgecolors=surface, linewidths=0.8)
        ax.grid(axis="y", color=grid, lw=0.9)
        ax.set_ylim(bottom=0)
        ax.set_xlabel("Test sequence in current window", color=muted, labelpad=8, fontsize=9.5)
        ax.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
        ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=6))
        ax.legend(loc="lower left", bbox_to_anchor=(0, 1.01), ncol=3, frameon=False, labelcolor=ink, fontsize=9.5)
    elif kind == "families":
        families = Counter(r[1] for r in series).most_common()
        keys = [k for k, _ in families]
        ax.set_yticks(range(len(keys)), [name(k) for k in keys])
        ax.invert_yaxis()
        start = [0] * len(keys)
        cells = Counter((r[1], r[3]) for r in series)
        for state, color in states.items():
            values = [cells[k, state] for k in keys]
            ax.barh(range(len(keys)), values, left=start, height=0.5, color=color, edgecolor=surface, linewidth=0.8, label=state)
            start = [a + b for a, b in zip(start, values)]
        max_total = max(start) if start else 1
        for i, total in enumerate(start):
            ax.text(total + max_total * 0.025, i, str(total), va="center", color=ink, fontsize=10, weight="bold")
        ax.set_xlim(0, max_total * 1.16)
        ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
        ax.grid(axis="x", color=grid, lw=0.9)
        ax.legend(loc="lower left", bbox_to_anchor=(0, 1.01), ncol=3, frameon=False, labelcolor=ink, fontsize=9.5)
    elif kind == "severity":
        levels = ["low", "medium", "high", "critical"]
        cells = Counter((r[2], r[3]) for r in series)
        matrix = [[cells[level, state] for level in levels] for state in states]
        vmax = max(max(map(max, matrix)), 1)
        ax.imshow(matrix, cmap=pal["cmap"], aspect="auto", vmin=0, vmax=vmax)
        ax.set_xticks(range(4), [s.title() for s in levels])
        ax.set_yticks(range(3), list(states))
        ax.set_xticks([x - 0.5 for x in range(1, 4)], minor=True)
        ax.set_yticks([y - 0.5 for y in range(1, 3)], minor=True)
        ax.grid(which="minor", color=surface, linestyle="-", linewidth=2.5)
        ax.tick_params(which="minor", bottom=False, left=False)
        ax.set_xlabel("Assessed threat severity", color=muted, labelpad=9, fontsize=9.5)
        dark_cell_text = "#0f172a" if theme == "dark" else "#ffffff"
        for y, row in enumerate(matrix):
            for x, value in enumerate(row):
                ax.text(
                    x, y, str(value), ha="center", va="center", fontsize=12.5, weight="bold",
                    color=dark_cell_text if value > 0.55 * vmax else ink,
                )
    elif kind == "flow":
        ax.axis("off")
        ax.set(xlim=(0, 1), ylim=(0, 1))
        total = len(series)

        def box(x, y, title, value, color, fill):
            ax.add_patch(
                FancyBboxPatch(
                    (x - 0.145, y - 0.11), 0.29, 0.22,
                    boxstyle="round,pad=0.01,rounding_size=0.03",
                    fc=fill, ec=color, lw=1.4,
                )
            )
            ax.text(x, y + 0.042, title, color=muted if color == ink else color, ha="center", va="center", fontsize=9.2, weight="medium")
            ax.text(x, y - 0.042, str(value), color=ink if color == ink else color, ha="center", va="center", fontsize=13.5, weight="bold")

        box(0.5, 0.84, "Recorded tests", total, ink, pal["box_bg"])
        box(0.5, 0.50, "Service check", "Control outcome", pal["arrow"], surface)
        ax.annotate("", (0.5, 0.625), (0.5, 0.72), arrowprops=dict(arrowstyle="-|>", color=pal["arrow"], lw=1.3))
        for x, (state, color) in zip([0.16, 0.5, 0.84], states.items()):
            ax.annotate("", (x, 0.275), (0.5, 0.38), arrowprops=dict(arrowstyle="-|>", color=color, lw=1.3, alpha=0.85))
            share = f"{counts[state]} ({(100 * counts[state] / total):.0f}%)"
            box(x, 0.15, state, share, color, tints[state])
    else:
        raise ValueError(kind)

    out = BytesIO()
    canvas.print_png(out)
    fig.clear()
    return out.getvalue()


def learning_chart(kind, insights, theme="light"):
    """Render concise comparison charts showing how much the system learned from failures."""
    resolved = "dark" if theme == "dark" else "light"
    summary = insights.get("summary") or {}
    ms = insights.get("model_summary") or {}
    model_items = tuple(
        (
            f["sample_id"],
            name(f["true_family"]),
            round(float(f["original_confidence"]) * 100, 1),
            round(float(f["adapted_confidence"]) * 100, 1),
        )
        for f in (insights.get("model_feedback") or [])
        if f.get("status") == "active"
    )[:6]
    policy_total = int(summary.get("total_cases") or 0)
    policy_learned = int(summary.get("active_learned") or 0)
    policy_validated = int(summary.get("validated_passed") or 0)
    model_learned = int(ms.get("active_learned") or 0)
    model_gaps = int(ms.get("gaps_detected") or 0)
    key = (
        kind,
        resolved,
        policy_total,
        policy_learned,
        policy_validated,
        model_learned,
        model_gaps,
        model_items,
    )
    with LOCK:
        return _render_learning(key)


@lru_cache(maxsize=32)
def _render_learning(key):
    kind, theme, pol_total, pol_learned, pol_val, mod_learned, mod_gaps, model_items = key
    pal = THEMES[theme]
    ink = pal["ink"]
    muted = pal["muted"]
    grid = pal["grid"]
    surface = pal["surface"]
    safe_c = pal["states"]["Safe"]
    warn_c = pal["states"]["Critical"]
    neutral_c = pal["states"]["Unverified"]
    blue_c = pal["line_blue"]

    fig = Figure(figsize=(6.4, 3.2), dpi=140, facecolor=surface, layout="constrained")
    canvas = FigureCanvasAgg(fig)
    ax = fig.subplots()
    ax.set_facecolor(surface)
    ax.spines[:].set_visible(False)
    ax.tick_params(colors=muted, labelsize=9.5, length=0, pad=7)
    ax.set_axisbelow(True)

    if kind == "progress":
        pol_pending = max(0, pol_total - pol_learned)
        total_events = pol_total + mod_learned + mod_gaps
        if total_events == 0:
            ax.axis("off")
            ax.add_patch(
                FancyBboxPatch(
                    (0.14, 0.34), 0.72, 0.32,
                    boxstyle="round,pad=0.02,rounding_size=0.04",
                    fc=pal["box_bg"], ec=pal["box_border"], lw=1.0,
                )
            )
            ax.text(0.5, 0.52, "No failures recorded yet", ha="center", va="center", color=ink, fontsize=11, weight="bold")
            ax.text(0.5, 0.42, "Failures and learned adaptations appear here automatically.", ha="center", va="center", color=muted, fontsize=9.2)
        else:
            categories = ["Policy controls", "ML model"]
            learned_vals = [pol_learned, mod_learned]
            unlearned_vals = [pol_pending, mod_gaps]
            y = [0, 1]
            ax.barh(y, learned_vals, height=0.44, color=safe_c, edgecolor=surface, linewidth=0.8, label="Learned & active")
            ax.barh(y, unlearned_vals, left=learned_vals, height=0.44, color=neutral_c, alpha=0.55, edgecolor=surface, linewidth=0.8, label="Pending / safety-gated")
            totals = [a + b for a, b in zip(learned_vals, unlearned_vals)]
            xmax = max(max(totals), 1)
            for idx, (lv, tot) in enumerate(zip(learned_vals, totals)):
                pct_learned = f"{(100 * lv / tot):.0f}%" if tot else "0%"
                ax.text(tot + xmax * 0.03, idx, f"{lv}/{tot} learned ({pct_learned})", va="center", color=ink, fontsize=9.8, weight="bold")
            ax.set_yticks(y, categories)
            ax.invert_yaxis()
            ax.set_xlim(0, xmax * 1.48)
            ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
            ax.grid(axis="x", color=grid, lw=0.9)
            ax.set_xlabel("Recorded failures & adaptations", color=muted, labelpad=8, fontsize=9.5)
            ax.legend(loc="lower left", bbox_to_anchor=(0, 1.02), ncol=2, frameon=False, labelcolor=ink, fontsize=9.5)
    elif kind == "impact":
        bars = []
        for _, fam_label, before, after in model_items:
            bars.append((f"Model\n{fam_label}", before, after))
        if pol_total > 0:
            pol_rate = round(100.0 * pol_learned / pol_total, 1)
            bars.append(("Policy\ncontainment", 0.0, pol_rate))
        if not bars or all(after == 0 for _, _, after in bars):
            ax.axis("off")
            ax.add_patch(
                FancyBboxPatch(
                    (0.14, 0.34), 0.72, 0.32,
                    boxstyle="round,pad=0.02,rounding_size=0.04",
                    fc=pal["box_bg"], ec=pal["box_border"], lw=1.0,
                )
            )
            ax.text(0.5, 0.52, "No active adaptations yet", ha="center", va="center", color=ink, fontsize=11, weight="bold")
            ax.text(0.5, 0.42, "Before-and-after metrics appear once fixes are learned.", ha="center", va="center", color=muted, fontsize=9.2)
        else:
            x = list(range(len(bars)))
            w = 0.34
            before_vals = [b[1] for b in bars]
            after_vals = [b[2] for b in bars]
            ax.bar([i - w / 2 for i in x], before_vals, width=w, color=warn_c, alpha=0.82, label="Before learning")
            ax.bar([i + w / 2 for i in x], after_vals, width=w, color=safe_c, label="After learning")
            for i, (bv, av) in enumerate(zip(before_vals, after_vals)):
                ax.text(i - w / 2, bv + 2.5, f"{bv:.0f}%", ha="center", va="bottom", color=muted, fontsize=8.8)
                ax.text(i + w / 2, av + 2.5, f"{av:.0f}%", ha="center", va="bottom", color=blue_c if theme == "light" else safe_c, fontsize=9.2, weight="bold")
            ax.set_xticks(x, [b[0] for b in bars])
            ax.set_ylim(0, 114)
            ax.set_yticks(range(0, 101, 25), [f"{n}%" for n in range(0, 101, 25)])
            ax.grid(axis="y", color=grid, lw=0.9)
            ax.legend(loc="lower left", bbox_to_anchor=(0, 1.02), ncol=2, frameon=False, labelcolor=ink, fontsize=9.5)
    else:
        raise ValueError(kind)

    out = BytesIO()
    canvas.print_png(out)
    fig.clear()
    return out.getvalue()
