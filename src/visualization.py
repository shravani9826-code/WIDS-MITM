"""
Visualization Helper (`src/visualization.py`)

Generates Matplotlib and Seaborn charts saved to `dashboard/static/charts/`
for display in the Flask monitoring dashboard and project reports.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

from config.settings import CHARTS_DIR

sns.set_theme(style="darkgrid")


def _apply_dark_style(fig: plt.Figure, ax: plt.Axes) -> None:
    fig.patch.set_facecolor("#0f172a")
    ax.set_facecolor("#1e293b")
    ax.tick_params(colors="#e2e8f0")
    ax.xaxis.label.set_color("#e2e8f0")
    ax.yaxis.label.set_color("#e2e8f0")
    ax.title.set_color("#f8fafc")
    for spine in ax.spines.values():
        spine.set_edgecolor("#334155")


def generate_dashboard_charts(
    channel_stats: list[dict[str, Any]],
    category_breakdown: list[dict[str, Any]],
    evaluation: dict[str, Any] | None = None,
    charts_dir: str | Path = CHARTS_DIR,
) -> dict[str, str]:
    """
    Render PNG charts using Matplotlib/Seaborn and return generated filenames.
    """
    out_dir = Path(charts_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: dict[str, str] = {}

    # 1. Channel-wise Traffic Distribution
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    _apply_dark_style(fig, ax)
    if channel_stats:
        ch_df = pd.DataFrame(channel_stats)
        melted = ch_df.melt(
            id_vars=["channel"],
            value_vars=["normal_packets", "suspicious_packets"],
            var_name="Traffic Class",
            value_name="Packet Count",
        )
        melted["Traffic Class"] = melted["Traffic Class"].replace(
            {"normal_packets": "Normal", "suspicious_packets": "Suspicious"}
        )
        sns.barplot(
            data=melted,
            x="channel",
            y="Packet Count",
            hue="Traffic Class",
            palette={"Normal": "#22c55e", "Suspicious": "#ef4444"},
            ax=ax,
        )
        legend = ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#e2e8f0")
        if legend and legend.get_title():
            legend.get_title().set_color("#f8fafc")
    else:
        ax.text(0.5, 0.5, "No channel data yet", ha="center", va="center", color="#94a3b8")
    ax.set_title("Multi-Channel Traffic Distribution (Normal vs Suspicious)")
    ax.set_xlabel("Wi-Fi Channel")
    ax.set_ylabel("Packet Count")
    fig.tight_layout()
    ch_path = out_dir / "channel_traffic.png"
    fig.savefig(ch_path, dpi=120)
    plt.close(fig)
    generated["channel_traffic"] = ch_path.name

    # 2. Detected Activity Categories
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    _apply_dark_style(fig, ax)
    if category_breakdown:
        cat_df = pd.DataFrame(category_breakdown)
        sns.barplot(
            data=cat_df,
            y="activity_category",
            x="count",
            hue="activity_category",
            palette="flare",
            legend=False,
            ax=ax,
        )
    else:
        ax.text(0.5, 0.5, "No alerts recorded yet", ha="center", va="center", color="#94a3b8")
    ax.set_title("Detected Suspicious Activity Categories")
    ax.set_xlabel("Alert Count")
    ax.set_ylabel("Category")
    fig.tight_layout()
    cat_path = out_dir / "activity_categories.png"
    fig.savefig(cat_path, dpi=120)
    plt.close(fig)
    generated["activity_categories"] = cat_path.name

    # 3. Random Forest Confusion Matrix
    fig, ax = plt.subplots(figsize=(5.5, 4.2))
    _apply_dark_style(fig, ax)
    cm = (evaluation or {}).get("confusion_matrix") or [[0, 0], [0, 0]]
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Normal", "Suspicious"],
        yticklabels=["Normal", "Suspicious"],
        cbar=False,
        ax=ax,
    )
    ax.set_title("Random Forest Confusion Matrix")
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    fig.tight_layout()
    cm_path = out_dir / "confusion_matrix.png"
    fig.savefig(cm_path, dpi=120)
    plt.close(fig)
    generated["confusion_matrix"] = cm_path.name

    # 4. Feature Importance Chart
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    _apply_dark_style(fig, ax)
    fi = (evaluation or {}).get("feature_importances") or []
    if fi:
        fi_df = pd.DataFrame(fi[:8])
        sns.barplot(
            data=fi_df,
            y="feature",
            x="importance",
            hue="feature",
            palette="viridis",
            legend=False,
            ax=ax,
        )
    else:
        ax.text(0.5, 0.5, "Model evaluation not available", ha="center", va="center", color="#94a3b8")
    ax.set_title("Top Random Forest Feature Importances")
    ax.set_xlabel("Relative Importance")
    ax.set_ylabel("Feature")
    fig.tight_layout()
    fi_path = out_dir / "feature_importance.png"
    fig.savefig(fi_path, dpi=120)
    plt.close(fig)
    generated["feature_importance"] = fi_path.name

    return generated
