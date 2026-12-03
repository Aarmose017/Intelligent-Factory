"""Team A poster, 36 x 48 in portrait. Every chart number is read from logs/replay/results.json.

    python make_poster.py <path to results.json>   -> poster.html, then print to PDF with Chrome
"""
import json
import re
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).parent
R = json.loads(Path(sys.argv[1]).read_text())
S5 = R["by_topology"]["single"]["by_delay"]["5"]
PX = 96  # svg units per inch, so 1 unit = 1 css px; 28 pt = 37.3 px

GOOD, DEG, BAD = "#2E7D5B", "#C98A1B", "#B23A3A"
NAVY, GOLD, INK, MUTED, RULE = "#081E3F", "#B6862C", "#1A1D24", "#4A5060", "#C9CED8"

ATTACKS = [("drift", "Drift", "T0836"), ("brute_force_io", "Brute I/O", "T0806"),
           ("skip_step", "Skip step", "T0889"), ("device_shutdown", "Shutdown", "T0816"),
           ("spoof_report", "Spoof", "T1692.002")]


def r1(v):
    v = round(v, 1)
    return str(int(v)) if v == int(v) else str(v)


def t(x, y, s, size=38, anchor="start", weight=400, fill=INK, extra=""):
    return (f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" font-weight="{weight}" '
            f'fill="{fill}" {extra}>{escape(str(s))}</text>')


def svg(W, H):
    return f'<svg viewBox="0 0 {W} {H}" width="{W / PX}in" height="{H / PX}in" xmlns="http://www.w3.org/2000/svg">'


# ---------- Figure 2: output with the layer on and off ----------
def output_chart():
    W, H = 1300, 660
    left, right, top, bottom = 250, 40, 70, 130
    xmax = 260
    sx = lambda v: left + (W - left - right) * v / xmax
    bar, gap_pair, gap_row = 34, 5, 30
    out = [svg(W, H)]
    lx = left
    for name, col in (("good", GOOD), ("degraded", DEG), ("bad", BAD)):
        out.append(f'<rect x="{lx}" y="10" width="34" height="34" fill="{col}"/>')
        out.append(t(lx + 46, 40, name, 42))
        lx += 70 + len(name) * 22
    for v in range(0, xmax + 1, 50):
        x = sx(v)
        out.append(f'<line x1="{x}" y1="{top - 8}" x2="{x}" y2="{H - bottom + 8}" stroke="{RULE}" stroke-width="2"/>')
        out.append(t(x, H - bottom + 52, v, 42, "middle", fill=MUTED))
    base = S5["clean / layer on"]["good_items"]
    y = top
    for key, label, tech in ATTACKS:
        out.append(t(left - 24, y + bar - 2, label, 44, "end", 600))
        out.append(t(left - 24, y + bar + 38, tech, 42, "end", fill=MUTED, extra='font-family="Consolas, monospace"'))
        for side in ("on", "off"):
            m = S5[f"{key} / layer {side}"]
            x = left
            for val, col in ((m["good_items"], GOOD), (m["degraded_items"], DEG), (m["bad_items"], BAD)):
                w = sx(val) - left
                if w > 0:
                    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{bar}" fill="{col}" '
                               f'opacity="{1 if side == "on" else .55}"/>')
                x += w
            out.append(t(x + 12, y + bar - 8, side, 42, fill=INK if side == "on" else MUTED,
                         weight=600 if side == "on" else 400))
            y += bar + gap_pair
        y += gap_row - gap_pair
    bx = sx(base)
    out.append(f'<line x1="{bx}" y1="{top - 8}" x2="{bx}" y2="{H - bottom + 8}" stroke="{NAVY}" '
               f'stroke-width="4" stroke-dasharray="14 10"/>')
    out.append(t((left + W - right) / 2, H - 22, "Items at the Sink per 200 s run (mean of 10 seeds)", 42, "middle", 600))
    out.append("</svg>")
    return "".join(out)


# ---------- Figure 3: operator delay sweep ----------
def delay_chart():
    rows = R["delay_sweep"]["single"]
    W, H = 900, 660
    left, right, top, bottom = 130, 40, 40, 130
    ymax = 100
    n = len(rows)
    sx = lambda i: left + (W - left - right) * i / (n - 1)
    sy = lambda v: top + (H - top - bottom) * (1 - v / ymax)
    out = [svg(W, H)]
    for v in range(0, ymax + 1, 25):
        out.append(f'<line x1="{left}" y1="{sy(v)}" x2="{W - right}" y2="{sy(v)}" stroke="{RULE}" stroke-width="2"/>')
        out.append(t(left - 14, sy(v) + 13, v, 42, "end", fill=MUTED))
    for i, r in enumerate(rows):
        out.append(t(sx(i), H - bottom + 52, r["operator_delay_s"], 42, "middle", fill=MUTED))
    k15 = next(i for i, r in enumerate(rows) if r["operator_delay_s"] == 15)
    out.append(f'<rect x="{sx(k15)}" y="{top}" width="{sx(n - 1) - sx(k15)}" height="{H - top - bottom}" '
               f'fill="{BAD}" opacity=".07"/>')
    for key, col in (("good_lost", BAD), ("bad_prevented", GOOD)):
        pts = " ".join(f"{sx(i)},{sy(r[key])}" for i, r in enumerate(rows))
        out.append(f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="7" stroke-linejoin="round"/>')
        for i, r in enumerate(rows):
            out.append(f'<circle cx="{sx(i)}" cy="{sy(r[key])}" r="10" fill="{col}"/>')
    out.append(t(sx(n - 1) - 24, sy(rows[-1]["good_lost"]) + 70, "good lost", 42, "end", 600, BAD))
    out.append(t(sx(0) + 10, sy(25) - 24, "bad prevented", 42, "start", 600, GOOD))
    out.append(t((left + W - right) / 2, H - 22, "Operator confirmation delay (s)", 42, "middle", 600))
    out.append(f'<text transform="translate(38 {(top + H - bottom) / 2}) rotate(-90)" font-size="42" '
               f'text-anchor="middle" font-weight="600" fill="{INK}">Items per run</text>')
    out.append("</svg>")
    return "".join(out)


# ---------- Figure 1: architecture ----------
def arch():
    W, H = 3264, 800
    o = [svg(W, H),
         '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto">'
         f'<path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
         '<marker id="g" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto">'
         f'<path d="M0,0 L10,5 L0,10 z" fill="{GOLD}"/></marker></defs>']

    # drawn 3264 wide, shown about 21.6 in wide (scale 0.635): 60 units print at 28.6 pt
    def box(x, y, w, h, title, lines, fill="#FFFFFF", stroke=NAVY, title_fill=NAVY):
        o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="4"/>')
        o.append(t(x + w / 2, y + 76, title, 62, "middle", 600, title_fill))
        for i, ln in enumerate(lines):
            o.append(t(x + w / 2, y + 150 + i * 68, ln, 60, "middle"))

    def arrow(x1, y1, x2, y2, col=NAVY, m="a"):
        o.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-width="7" marker-end="url(#{m})"/>')

    y, h = 6, 340
    box(0, y, 600, h, "Line", ["FactorySimPy [2,3]", "1 or 2 machines"])
    box(700, y, 520, h, "Detector", ["Team B, or our", "stand-in"], fill="#F2F4F8")
    box(1320, y, 600, h, "Receiver", ["FastAPI [4], mTLS", "+ sender key", "schema, dupes"])
    box(2020, y, 580, h, "Responder", ["alerts → incident", "policy → tier", "rate limit"])
    box(2700, y, 564, h, "Actions", ["T0 log, T1 alert", "T2 isolate", "T3 safe state"])
    for x1, x2 in ((600, 700), (1220, 1320), (1920, 2020), (2600, 2700)):
        arrow(x1, y + h / 2, x2, y + h / 2)
    yl = y + h + 84
    o.append(f'<path d="M2982,{y + h} L2982,{yl} L300,{yl} L300,{y + h + 12}" fill="none" '
             f'stroke="{NAVY}" stroke-width="7" marker-end="url(#a)"/>')
    o.append(f'<rect x="700" y="{yl - 40}" width="1880" height="80" fill="#FFFFFF"/>')
    o.append(t(1640, yl + 19, "isolate or drain the line, restart after a check", 60, "middle", 600, NAVY))
    y2, h2 = 510, 284
    box(0, y2, 760, h2, "Attack injection", ["5 ATT&CK attacks [1]", "labelled ground truth"],
        fill="#FBF6EC", stroke=GOLD, title_fill="#7A5A16")
    box(860, y2, 760, h2, "Replay harness", ["10 seeds, on vs off", "delay, false alerts"],
        fill="#FBF6EC", stroke=GOLD, title_fill="#7A5A16")
    box(1720, y2, 760, h2, "Hash-chained log", ["SHA-256 per line [6]", "verify_log.py"])
    box(2580, y2, 684, h2, "Watchdog, UI", ["fails open", "read-only"])
    o.append(f'<line x1="2310" y1="{y + h}" x2="2310" y2="{y2}" stroke="{NAVY}" stroke-width="6" '
             f'stroke-dasharray="16 12" marker-end="url(#a)"/>')
    arrow(760, y2 + h2 / 2, 860, y2 + h2 / 2, GOLD, "g")
    arrow(1620, y2 + h2 / 2, 1720, y2 + h2 / 2, GOLD, "g")
    o.append("</svg>")
    return "".join(o)


on = lambda k: S5[f"{k} / layer on"]
off = lambda k: S5[f"{k} / layer off"]
acting = ["drift", "skip_step", "brute_force_io", "device_shutdown"]
wrong = sum((v.get("wrong_actions") or 0) for topo in R["by_topology"].values()
            for d in topo["by_delay"].values() for v in d.values())
cov = R["coverage"]
P5 = R["by_topology"]["parallel"]["by_delay"]["5"]
par_good, par_base = P5["drift / layer on"]["good_items"], P5["clean / layer on"]["good_items"]
# an evasion attack counts as caught when the static policy never isolates and the composite rules always do
caught = {t: sum(e["static_isolated_rate"] == 0 and e["hardened_isolated_rate"] == 1 for e in R["evasion"][t])
          for t in R["evasion"]}
assert len(set(caught.values())) == 1, caught  # the sentence below assumes both lines agree
n_eva = len(R["evasion"]["single"])

subs = {
    "%ARCH%": arch(),
    "%FIG2%": output_chart(),
    "%FIG3%": delay_chart(),
    "%REC%": f"{min(on(k)['recovery_rate'] for k in acting) * 100:.0f}%",
    "%WRONG%": str(int(wrong)),
    "%COV%": f'{cov["with_a_policy_action"]} of {cov["techniques_in_threat_analysis"]}',
    "%DRIFT_DEG%": f'{r1(off("drift")["degraded_items"])} → {r1(on("drift")["degraded_items"])}',
    "%SKIP_BAD%": f'{r1(off("skip_step")["bad_items"])} → {r1(on("skip_step")["bad_items"])}',
    "%SHUT_LOSS%": r1(off("device_shutdown")["good_items"] - on("device_shutdown")["good_items"]),
    "%BASE%": str(S5["clean / layer on"]["good_items"]),
    "%PAR%": f"{par_good / par_base:.0%} of output ({r1(par_good)} of {r1(par_base)} items)",
    "%EVA%": f"{caught['single']} of {n_eva}",
    "%FP1%": next(f'False alerts at {r["fp_rate"]:.0%} per tick cost {r1(r["good_lost_limited"])} good items '
                  f'({r["good_lost_limited"] / r["baseline_good"]:.0%} of output).'
                  for r in R["fp_sweep"]["single"] if r["fp_rate"] == 0.01),
}
html = (HERE / "poster.template.html").read_text(encoding="utf-8")
for k, v in subs.items():
    html = html.replace(k, v)
left = re.findall(r"%[A-Z0-9_]+%", html)
assert not left, left
(HERE / "poster.html").write_text(html, encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")  # the summary has arrows; the Windows console default is cp1252
print("ok", {k: v for k, v in subs.items() if not v.startswith("<svg")})
