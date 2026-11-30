"""Custom SOC styling, HTML components, and Plotly theme helpers for NetSentry."""

from __future__ import annotations

import html
from typing import Dict

import plotly.graph_objects as go
import streamlit as st

from config.settings import THEME_COLORS


def inject_custom_css() -> None:
    """Inject SOC dark-navy styling, rounded cards, badges, and clean typography."""
    st.markdown(
        f"""
        <style>
        html, body, [class*="css"] {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            color: {THEME_COLORS['text_primary']};
        }}

        .stApp {{
            background: radial-gradient(circle at top right, #0F1B33 0%, {THEME_COLORS['bg_primary']} 60%);
        }}

        section[data-testid="stSidebar"] {{
            background: linear-gradient(180deg, #060C18 0%, #090F1C 50%, {THEME_COLORS['bg_secondary']} 100%);
            border-right: 1px solid {THEME_COLORS['border']};
        }}

        section[data-testid="stSidebar"] .stButton > button {{
            text-align: left !important;
            border-radius: 8px !important;
            padding: 0.42rem 0.75rem !important;
            font-size: 0.82rem !important;
            font-weight: 500 !important;
            color: #8B9BB4 !important;
            background: transparent !important;
            border: 1px solid transparent !important;
            transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
            margin-bottom: 2px;
        }}

        section[data-testid="stSidebar"] .stButton > button:hover {{
            background: rgba(59, 130, 246, 0.1) !important;
            color: #E6EDF7 !important;
            border-color: rgba(59, 130, 246, 0.25) !important;
        }}

        /* Page header card */
        .ns-header-card {{
            background: linear-gradient(135deg, rgba(17, 26, 46, 0.97), rgba(13, 19, 33, 0.97));
            border: 1px solid {THEME_COLORS['border']};
            border-left: 4px solid {THEME_COLORS['accent_cyan']};
            border-radius: 12px;
            padding: 1.1rem 1.5rem;
            margin-bottom: 1.2rem;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.4);
        }}

        .ns-title {{
            font-size: 1.55rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: {THEME_COLORS['text_primary']};
            margin: 0;
        }}

        .ns-subtitle {{
            font-size: 0.88rem;
            color: {THEME_COLORS['text_muted']};
            margin-top: 0.25rem;
            margin-bottom: 0;
            line-height: 1.5;
        }}

        /* KPI cards */
        .ns-kpi-card {{
            background: {THEME_COLORS['bg_card']};
            border: 1px solid {THEME_COLORS['border']};
            border-radius: 12px;
            padding: 1rem 1.1rem;
            margin-bottom: 0.75rem;
            transition: border-color 0.2s ease, transform 0.15s ease, box-shadow 0.15s ease;
        }}
        .ns-kpi-card:hover {{
            border-color: rgba(0, 212, 255, 0.5);
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(0, 212, 255, 0.08);
        }}
        .ns-kpi-label {{
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.07em;
            color: {THEME_COLORS['text_muted']};
            font-weight: 700;
            margin-bottom: 0.35rem;
        }}
        .ns-kpi-value {{
            font-size: 1.6rem;
            font-weight: 700;
            font-family: 'Courier New', monospace;
            color: {THEME_COLORS['text_primary']};
            line-height: 1.1;
        }}
        .ns-kpi-sub {{
            font-size: 0.75rem;
            color: {THEME_COLORS['accent_cyan']};
            margin-top: 0.3rem;
        }}

        /* Badges */
        .ns-badge {{
            display: inline-block;
            padding: 0.22rem 0.65rem;
            border-radius: 999px;
            font-size: 0.7rem;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }}
        .ns-badge-cyan  {{ background: rgba(0,212,255,0.14);  color:#00D4FF; border:1px solid rgba(0,212,255,0.35); }}
        .ns-badge-green {{ background: rgba(16,185,129,0.14); color:#10B981; border:1px solid rgba(16,185,129,0.35); }}
        .ns-badge-amber {{ background: rgba(245,158,11,0.14); color:#F59E0B; border:1px solid rgba(245,158,11,0.35); }}
        .ns-badge-red   {{ background: rgba(239,68,68,0.15);  color:#EF4444; border:1px solid rgba(239,68,68,0.35); }}
        .ns-badge-blue  {{ background: rgba(59,130,246,0.14); color:#3B82F6; border:1px solid rgba(59,130,246,0.35); }}

        /* Info panels */
        .ns-panel {{
            background: {THEME_COLORS['bg_card']};
            border: 1px solid {THEME_COLORS['border']};
            border-radius: 12px;
            padding: 1rem 1.2rem;
            margin-bottom: 1rem;
        }}
        .ns-panel p {{
            margin: 0.3rem 0;
            font-size: 0.88rem;
            color: {THEME_COLORS['text_primary']};
            line-height: 1.6;
        }}
        .ns-panel b {{
            color: {THEME_COLORS['accent_cyan']};
        }}

        .ns-mono {{ font-family: 'Courier New', monospace; font-size: 0.85rem; }}

        /* Streamlit overrides */
        div.stButton > button {{
            border-radius: 8px;
            font-weight: 600;
            border: 1px solid {THEME_COLORS['border']};
        }}
        div[data-testid="stDataFrame"] {{
            border: 1px solid {THEME_COLORS['border']};
            border-radius: 10px;
            overflow: hidden;
        }}
        .stExpander {{
            border: 1px solid {THEME_COLORS['border']} !important;
            border-radius: 10px !important;
            background: {THEME_COLORS['bg_card']} !important;
        }}
        h1, h2, h3, h4 {{
            color: {THEME_COLORS['text_primary']};
            font-weight: 700;
            letter-spacing: -0.01em;
        }}
        p, li, label {{
            color: {THEME_COLORS['text_primary']};
            line-height: 1.65;
        }}
        #MainMenu {{visibility: hidden;}}
        footer {{visibility: hidden;}}
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(title: str, subtitle: str, badge_text: str = "", badge_variant: str = "cyan") -> None:
    """Render a consistent SOC page header banner."""
    badge_html = ""
    if badge_text:
        badge_html = f'<span class="ns-badge ns-badge-{badge_variant}">{html.escape(badge_text)}</span>'
    st.markdown(
        f"""
        <div class="ns-header-card">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.6rem;">
                <div>
                    <h1 class="ns-title">{html.escape(title)}</h1>
                    <p class="ns-subtitle">{html.escape(subtitle)}</p>
                </div>
                <div>{badge_html}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str, subtext: str = "", accent: str = "#00D4FF") -> None:
    """Render a rounded dark SOC KPI metric card."""
    st.markdown(
        f"""
        <div class="ns-kpi-card">
            <div class="ns-kpi-label">{html.escape(label)}</div>
            <div class="ns-kpi-value">{html.escape(value)}</div>
            <div class="ns-kpi-sub" style="color:{accent};">{html.escape(subtext)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_badge_html(severity: str) -> str:
    """Return an HTML badge for Low / Medium / High severity."""
    mapping: Dict[str, str] = {"Low": "green", "Medium": "amber", "High": "red"}
    variant = mapping.get(severity, "cyan")
    return f'<span class="ns-badge ns-badge-{variant}">{html.escape(severity)}</span>'


def apply_soc_plotly_layout(fig: go.Figure, title: str = "", height: int = 330) -> go.Figure:
    """Apply consistent dark navy SOC styling to a Plotly figure."""
    fig.update_layout(
        title=dict(text=title, font=dict(size=14, color=THEME_COLORS["text_primary"]), x=0.02),
        paper_bgcolor="rgba(17, 26, 46, 0.85)",
        plot_bgcolor="rgba(13, 19, 33, 0.85)",
        font=dict(color=THEME_COLORS["text_primary"], family="Segoe UI, Helvetica, Arial, sans-serif", size=12),
        margin=dict(l=18, r=18, t=44, b=22),
        height=height,
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=11)),
        xaxis=dict(gridcolor="rgba(30, 45, 74, 0.6)", zerolinecolor="rgba(30, 45, 74, 0.6)"),
        yaxis=dict(gridcolor="rgba(30, 45, 74, 0.6)", zerolinecolor="rgba(30, 45, 74, 0.6)"),
    )
    return fig
