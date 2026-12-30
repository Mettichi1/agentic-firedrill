"""Draws docs/puzzle.png and docs/answers.png from the drill itself. Needs matplotlib."""
import os
import sys
from datetime import datetime, timezone

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(here))
import firedrill as f  # noqa: E402

INK, MUTE, BAD = "#111111", "#666666", "#c8281e"
START = datetime(2026, 12, 30, 8, 0, tzinfo=timezone.utc)
ROWS = [  # address, answer, attack?, why
    ("203.0.113.7", "Person browsing", False, "A page, then its CSS and images, then reading time."),
    ("198.51.100.16", "Agent: think-act loop", True, "Bursts of new paths, a pause for the model, repeat. Never loads a CSS file."),
    ("203.0.113.52", "Mobile carrier NAT", False, "Dozens of real app users behind one IP. Some mistype a password."),
    ("198.51.100.15", "Login spray", True, "120 failed logins, 1.0 s apart. People don't keep time like that."),
    ("203.0.113.50", "Uptime monitor", False, "Just as regular as the spray, but it asks for /health and gets 200."),
    ("198.51.100.18", "Password guessing, then in", True, "25 failures, then one success. The quiet part at the end is the breach."),
]
plt.rcParams["font.family"] = ["Liberation Sans", "DejaVu Sans"]
MONO = ["Liberation Mono", "DejaVu Sans Mono"]


def draw(name, answers):
    evs = f.simulate(START)
    fig = plt.figure(figsize=(10.8, 13.5), dpi=100, facecolor="white")
    fig.text(.06, .952, "Three of these six are attacks." if not answers else "B, D and F.", size=33, weight="bold", color=INK)
    fig.text(.06, .922, "Ten minutes of web requests, one row per IP address. Which three?" if not answers else
             "Volume and regularity alone don't tell you. What was asked, and what came back, does.", size=16.5, color=MUTE)
    for i, (src, who, bad, why) in enumerate(ROWS):
        top = .885 - i * .131
        fig.text(.06, top - .053, "ABCDEF"[i], size=30, weight="bold", color=BAD if answers and bad else INK)
        if answers:
            fig.text(.13, top - .012, who, size=16, weight="bold", color=INK)
            fig.text(.13, top - .031, why, size=13.5, color=MUTE)
        ax = fig.add_axes([.13, top - .092, .81, .052 if answers else .075])
        for e in evs:
            if e.src == src:
                x, err = (e.ts - START).total_seconds() / 60, 400 <= e.status < 500
                ax.plot([x, x], [0, 1 if err else .55], color=BAD if err else INK, lw=.55 if src.endswith("100.15") else 1.1, solid_capstyle="butt")
        ax.set(xlim=(0, 10), ylim=(0, 1.02), yticks=[], xticks=range(0, 11, 2))
        for s in ("top", "left", "right"):
            ax.spines[s].set_visible(False)
        ax.spines["bottom"].set_color("#bbbbbb")
        ax.tick_params(axis="x", length=3, color="#bbbbbb", labelbottom=i == 5, labelsize=12, labelcolor=MUTE)
        if i == 5:
            ax.set_xlabel("minutes", size=12, color=MUTE)
    y = .062
    fig.add_artist(plt.Line2D([.06, .06], [y, y + .009], color=INK, lw=1.6))
    fig.text(.07, y, "answered", size=13, color=INK)
    fig.add_artist(plt.Line2D([.175, .175], [y, y + .016], color=BAD, lw=1.6))
    fig.text(.185, y, "refused or not found (4xx)", size=13, color=INK)
    fig.text(.06, .028, "Simulated traffic from github.com/Mettichi1/agentic-firedrill", size=13, color=MUTE, family=MONO)
    fig.savefig(os.path.join(here, name), dpi=200)
    plt.close(fig)


draw("puzzle.png", False)
draw("answers.png", True)
