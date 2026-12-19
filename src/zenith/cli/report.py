"""Self-contained static HTML security & activity report generator for Zenith audit logs."""

import html
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def generate_html_report(
    events: List[Dict[str, Any]],
    title: str = "Zenith Sentinel Security & Activity Report",
    target_date: Optional[str] = None,
) -> str:
    """Generate a sleek, dark-mode, zero-dependency static HTML executive audit dashboard."""
    # Handle target_date filtering if specified
    today_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    effective_filter_date = None
    if target_date:
        effective_filter_date = today_iso if target_date.lower() == "today" else target_date
        filtered_events = [
            e for e in events if e.get("timestamp", "").startswith(effective_filter_date)
        ]
    else:
        filtered_events = list(events)

    # Extract all distinct dates in dataset for selector
    all_dates = sorted(
        list({e.get("timestamp", "")[:10] for e in events if e.get("timestamp") and len(e.get("timestamp", "")) >= 10}),
        reverse=True,
    )

    total_events = len(filtered_events)
    block_count = sum(1 for e in filtered_events if e.get("decision") == "BLOCK")
    approval_count = sum(1 for e in filtered_events if e.get("decision") == "REQUIRE_APPROVAL")
    block_rate = (block_count / total_events * 100) if total_events > 0 else 0.0

    latencies = [e.get("latency_us", 0.0) for e in filtered_events if "latency_us" in e]
    avg_latency = (sum(latencies) / len(latencies)) if latencies else 0.0

    # Total metric value (e.g. monetary volume)
    total_metric_value = sum(
        float(e.get("metric_value", 0.0) or 0.0)
        for e in filtered_events
        if e.get("metric_value") is not None
    )

    # Bucket latencies
    lat_under_50 = sum(1 for lat in latencies if lat < 50)
    lat_50_100 = sum(1 for lat in latencies if 50 <= lat < 100)
    lat_100_500 = sum(1 for lat in latencies if 100 <= lat < 500)
    lat_over_500 = sum(1 for lat in latencies if lat >= 500)

    # Group by category
    categories_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "allow": 0, "block": 0, "approval": 0, "metric_sum": 0.0}
    )
    for e in filtered_events:
        cat = e.get("category") or "general"
        dec = e.get("decision", "UNKNOWN")
        categories_stats[cat]["total"] += 1
        if dec == "ALLOW":
            categories_stats[cat]["allow"] += 1
        elif dec == "BLOCK":
            categories_stats[cat]["block"] += 1
        elif dec == "REQUIRE_APPROVAL":
            categories_stats[cat]["approval"] += 1

        val = e.get("metric_value")
        if val is not None and isinstance(val, (int, float)):
            categories_stats[cat]["metric_sum"] += float(val)

    # Group by agent_id
    agents_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "total": 0,
            "allow": 0,
            "block": 0,
            "approval": 0,
            "metric_sum": 0.0,
            "tools": defaultdict(int),
        }
    )
    for e in filtered_events:
        aid = e.get("agent_id") or "unassigned"
        dec = e.get("decision", "UNKNOWN")
        tname = e.get("tool_name", "unknown")
        agents_stats[aid]["total"] += 1
        agents_stats[aid]["tools"][tname] += 1
        if dec == "ALLOW":
            agents_stats[aid]["allow"] += 1
        elif dec == "BLOCK":
            agents_stats[aid]["block"] += 1
        elif dec == "REQUIRE_APPROVAL":
            agents_stats[aid]["approval"] += 1

        val = e.get("metric_value")
        if val is not None and isinstance(val, (int, float)):
            agents_stats[aid]["metric_sum"] += float(val)

    # Tool breakdown for top tools chart
    tool_counts: Dict[str, Dict[str, int]] = {}
    for e in filtered_events:
        tname = e.get("tool_name", "unknown")
        dec = e.get("decision", "UNKNOWN")
        if tname not in tool_counts:
            tool_counts[tname] = {"ALLOW": 0, "BLOCK": 0, "REQUIRE_APPROVAL": 0}
        if dec in tool_counts[tname]:
            tool_counts[tname][dec] += 1

    # Format helpers
    def format_metric(cat_name: str, val: float) -> str:
        if val == 0:
            return "$0.00" if cat_name.lower() in ("payments", "finance", "billing") else "0"
        if cat_name.lower() in ("payments", "finance", "billing") or "amount" in cat_name.lower():
            # If value looks like cents (> 100 and typically large integer) or dollars
            return f"${val:,.2f}"
        return f"{val:,.2f}"

    date_filter_display = effective_filter_date or "All Recorded Activity"

    def esc(val: Any) -> str:
        return html.escape("" if val is None else str(val), quote=True)

    def safe_badge_cls(val: Any) -> str:
        raw = str(val or "allow").lower().replace("_", "-")
        return re.sub(r"[^a-z0-9-]", "", raw) or "allow"

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
  <title>{esc(title)}</title>
  <style>
    :root {{
      --bg: #090D16;
      --card-bg: #111827;
      --card-border: #1F2937;
      --card-hover: #1A2234;
      --text: #F3F4F6;
      --text-muted: #9CA3AF;
      --cyan: #00F0FF;
      --green: #10B981;
      --green-bg: rgba(16, 185, 129, 0.12);
      --red: #EF4444;
      --red-bg: rgba(239, 68, 68, 0.12);
      --yellow: #F59E0B;
      --yellow-bg: rgba(245, 158, 11, 0.12);
      --purple: #8B5CF6;
      --purple-bg: rgba(139, 92, 246, 0.12);
      --blue: #3B82F6;
      --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
      --mono: "JetBrains Mono", Consolas, "Fira Code", monospace;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      background-color: var(--bg);
      color: var(--text);
      font-family: var(--font);
      line-height: 1.5;
      padding: 32px;
      min-height: 100vh;
    }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 24px;
      border-bottom: 1px solid var(--card-border);
      margin-bottom: 32px;
      flex-wrap: wrap;
      gap: 16px;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .logo-badge {{
      background: linear-gradient(135deg, var(--cyan), var(--purple));
      color: #000;
      font-weight: 900;
      font-size: 18px;
      padding: 6px 14px;
      border-radius: 8px;
      letter-spacing: 1px;
    }}
    .title-group h1 {{
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.5px;
    }}
    .title-group p {{
      font-size: 13px;
      color: var(--text-muted);
    }}
    .controls-group {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .date-select {{
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      color: var(--text);
      font-family: var(--mono);
      font-size: 13px;
      padding: 6px 12px;
      border-radius: 8px;
      outline: none;
      cursor: pointer;
    }}
    .date-select:focus {{
      border-color: var(--cyan);
    }}
    .status-pill {{
      display: flex;
      align-items: center;
      gap: 8px;
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      padding: 6px 14px;
      border-radius: 9999px;
      font-size: 13px;
      font-weight: 500;
    }}
    .dot {{
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 10px var(--green);
    }}
    .section-title {{
      font-size: 16px;
      font-weight: 700;
      letter-spacing: -0.3px;
      margin-bottom: 16px;
      display: flex;
      align-items: center;
      gap: 8px;
    }}
    .section-title span.tag {{
      font-size: 11px;
      font-family: var(--mono);
      font-weight: 600;
      background: rgba(0, 240, 255, 0.12);
      color: var(--cyan);
      padding: 2px 8px;
      border-radius: 4px;
      text-transform: uppercase;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
      margin-bottom: 32px;
    }}
    .kpi-card {{
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 20px;
      transition: transform 0.15s ease, border-color 0.15s ease;
    }}
    .kpi-card:hover {{
      border-color: rgba(0, 240, 255, 0.4);
      transform: translateY(-2px);
    }}
    .kpi-label {{
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: var(--text-muted);
      margin-bottom: 8px;
    }}
    .kpi-value {{
      font-size: 26px;
      font-weight: 800;
      letter-spacing: -1px;
      font-family: var(--mono);
    }}
    .kpi-subtext {{
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 4px;
    }}

    /* Category Cards Grid */
    .category-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 16px;
      margin-bottom: 32px;
    }}
    .category-card {{
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 18px 20px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }}
    .category-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
    }}
    .category-name {{
      font-size: 14px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: var(--cyan);
      font-family: var(--mono);
    }}
    .category-total {{
      font-size: 18px;
      font-weight: 800;
      font-family: var(--mono);
    }}
    .category-stats-row {{
      display: flex;
      gap: 12px;
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 8px;
    }}
    .category-val-badge {{
      display: inline-block;
      margin-top: 8px;
      padding: 4px 8px;
      background: var(--purple-bg);
      border: 1px solid rgba(139, 92, 246, 0.3);
      color: var(--purple);
      border-radius: 6px;
      font-size: 12px;
      font-weight: 700;
      font-family: var(--mono);
    }}

    /* Panels & Tables */
    .panel {{
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 24px;
      margin-bottom: 32px;
    }}
    .panel-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 20px;
    }}
    .panel-title {{
      font-size: 15px;
      font-weight: 700;
      letter-spacing: -0.3px;
    }}
    .charts-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 24px;
      margin-bottom: 32px;
    }}
    @media (max-width: 900px) {{
      .charts-grid {{ grid-template-columns: 1fr; }}
    }}
    .bar-row {{
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 12px;
      font-size: 13px;
    }}
    .bar-label {{
      width: 140px;
      font-family: var(--mono);
      color: var(--text-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .bar-track {{
      flex: 1;
      height: 8px;
      background: rgba(255, 255, 255, 0.05);
      border-radius: 9999px;
      overflow: hidden;
    }}
    .bar-fill {{
      height: 100%;
      border-radius: 9999px;
      background: var(--cyan);
      transition: width 0.3s ease;
    }}
    .bar-value {{
      width: 50px;
      text-align: right;
      font-family: var(--mono);
      font-weight: 600;
      font-size: 12px;
    }}
    .table-container {{
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      overflow: hidden;
      margin-bottom: 32px;
    }}
    .table-toolbar {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 16px 20px;
      border-bottom: 1px solid var(--card-border);
      gap: 16px;
      flex-wrap: wrap;
    }}
    .search-input {{
      background: #0B0F17;
      border: 1px solid var(--card-border);
      border-radius: 8px;
      color: var(--text);
      font-family: var(--font);
      font-size: 13px;
      padding: 8px 14px;
      width: 280px;
      outline: none;
    }}
    .search-input:focus {{
      border-color: var(--cyan);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    th {{
      text-align: left;
      padding: 12px 18px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: var(--text-muted);
      background: #0B0F17;
      border-bottom: 1px solid var(--card-border);
    }}
    td {{
      padding: 12px 18px;
      border-bottom: 1px solid var(--card-border);
      vertical-align: middle;
    }}
    tr:hover td {{
      background: var(--card-hover);
    }}
    .badge {{
      display: inline-block;
      padding: 3px 8px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 700;
      font-family: var(--mono);
      letter-spacing: 0.5px;
    }}
    .badge-allow {{ background: var(--green-bg); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.3); }}
    .badge-block {{ background: var(--red-bg); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.3); }}
    .badge-approval,
    .badge-require-approval,
    .badge-require_approval {{ background: var(--yellow-bg); color: var(--yellow); border: 1px solid rgba(245, 158, 11, 0.3); }}
    .badge-secure {{ background: var(--green-bg); color: var(--green); }}
    .badge-flagged {{ background: var(--red-bg); color: var(--red); }}
    .badge-gated {{ background: var(--yellow-bg); color: var(--yellow); }}
    .mono {{ font-family: var(--mono); font-size: 12px; }}
    .args-cell {{
      max-width: 260px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: var(--text-muted);
      font-family: var(--mono);
      font-size: 12px;
    }}
  </style>
</head>
<body>
  <header class="header">
    <div class="brand">
      <div class="logo-badge">ZENITH</div>
      <div class="title-group">
        <h1>Multi-Agent Activity & Security Dashboard</h1>
        <p>End-of-day telemetry, runtime action authorization, and resource metrics</p>
      </div>
    </div>
    <div class="controls-group">
      <select id="dateFilterSelect" class="date-select" onchange="filterByDate(this.value)">
        <option value="ALL" {"selected" if not effective_filter_date else ""}>All Dates ({len(events)} events)</option>
        <option value="{esc(today_iso)}" {"selected" if effective_filter_date == today_iso else ""}>Today ({esc(today_iso)})</option>
        {"".join([f'<option value="{esc(d)}" {"selected" if effective_filter_date == d and d != today_iso else ""}>{esc(d)}</option>' for d in all_dates if d != today_iso])}
      </select>
      <div class="status-pill">
        <span class="dot"></span>
        <span class="mono">ACTIVE · {esc(date_filter_display)}</span>
      </div>
    </div>
  </header>

  <!-- High-level Security & Operational KPIs -->
  <section class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">Total Invocations</div>
      <div class="kpi-value" style="color: var(--cyan);">{total_events:,}</div>
      <div class="kpi-subtext">Evaluated agent actions</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Blocked Attacks</div>
      <div class="kpi-value" style="color: var(--red);">{block_count}</div>
      <div class="kpi-subtext">{block_rate:.1f}% block rate</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Human Approvals Gated</div>
      <div class="kpi-value" style="color: var(--yellow);">{approval_count}</div>
      <div class="kpi-subtext">High-risk actions held</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Total Value Tracked</div>
      <div class="kpi-value" style="color: var(--purple);">${total_metric_value:,.2f}</div>
      <div class="kpi-subtext">Processed metric volume</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Avg Runtime Overhead</div>
      <div class="kpi-value" style="color: var(--green);">{avg_latency:.1f} µs</div>
      <div class="kpi-subtext">Target: &lt; 2,000 µs (Safe AST)</div>
    </div>
  </section>

  <!-- Activity by Category Summary Grid -->
  <div class="section-title">
    Activity by Tool Category
    <span class="tag">{len(categories_stats)} Categories</span>
  </div>
  <section class="category-grid">
    {"".join([f'''
    <div class="category-card">
      <div>
        <div class="category-header">
          <span class="category-name">{esc(cat)}</span>
          <span class="category-total">{stats["total"]} calls</span>
        </div>
        <div class="bar-track" style="margin-bottom: 8px;">
          <div class="bar-fill" style="width: {(stats["total"] / max(total_events, 1) * 100):.1f}%;"></div>
        </div>
        <div class="category-stats-row">
          <span style="color: var(--green);">✔ {stats["allow"]} allowed</span>
          <span style="color: var(--red);">✘ {stats["block"]} blocked</span>
          <span style="color: var(--yellow);">⚠ {stats["approval"]} gated</span>
        </div>
      </div>
      {f'<div class="category-val-badge">Total Volume: {esc(format_metric(cat, stats["metric_sum"]))}</div>' if stats["metric_sum"] > 0 else ''}
    </div>''' for cat, stats in sorted(categories_stats.items(), key=lambda x: x[1]["total"], reverse=True)])}
  </section>

  <!-- Multi-Agent Activity & Security Breakdown Table -->
  <section class="table-container">
    <div class="table-toolbar">
      <div class="section-title" style="margin: 0;">
        Multi-Agent Fleet Breakdown
        <span class="tag">{len(agents_stats)} Active Agents</span>
      </div>
      <span class="mono" style="color: var(--text-muted); font-size: 12px;">Aggregated by agent_id</span>
    </div>
    <table>
      <thead>
        <tr>
          <th>Agent ID</th>
          <th>Total Actions</th>
          <th>Allowed</th>
          <th>Blocked</th>
          <th>Approvals</th>
          <th>Metric Value</th>
          <th>Top Invoked Tools</th>
          <th>Security Status</th>
        </tr>
      </thead>
      <tbody>
        {"".join([f'''
        <tr>
          <td class="mono" style="font-weight: 700; color: var(--cyan);">{esc(aid)}</td>
          <td class="mono" style="font-weight: 600;">{astats["total"]}</td>
          <td><span class="badge badge-allow">{astats["allow"]}</span></td>
          <td><span class="badge badge-block">{astats["block"]}</span></td>
          <td><span class="badge badge-approval">{astats["approval"]}</span></td>
          <td class="mono" style="font-weight: 600; color: var(--purple);">${astats["metric_sum"]:,.2f}</td>
          <td class="mono" style="color: var(--text-muted); font-size: 11px;">{", ".join([f"{esc(t)} ({c})" for t, c in list(astats["tools"].items())[:3]])}</td>
          <td>
            {'<span class="badge badge-flagged">FLAGGED</span>' if astats["block"] > 0 else ('<span class="badge badge-gated">ATTENTION</span>' if astats["approval"] > 0 else '<span class="badge badge-secure">NORMAL</span>')}
          </td>
        </tr>''' for aid, astats in sorted(agents_stats.items(), key=lambda x: x[1]["total"], reverse=True)])}
      </tbody>
    </table>
  </section>

  <!-- Latency and Tools Charts -->
  <section class="charts-grid">
    <div class="panel">
      <div class="panel-header">
        <h2 class="panel-title">Latency Distribution</h2>
        <span class="mono" style="color: var(--text-muted);">Microseconds (µs)</span>
      </div>
      <div class="bar-row">
        <div class="bar-label">&lt; 50 µs (Instant)</div>
        <div class="bar-track">
          <div class="bar-fill" style="width: {(lat_under_50 / max(total_events, 1) * 100):.1f}%; background: var(--green);"></div>
        </div>
        <div class="bar-value">{lat_under_50}</div>
      </div>
      <div class="bar-row">
        <div class="bar-label">50 - 100 µs</div>
        <div class="bar-track">
          <div class="bar-fill" style="width: {(lat_50_100 / max(total_events, 1) * 100):.1f}%; background: var(--cyan);"></div>
        </div>
        <div class="bar-value">{lat_50_100}</div>
      </div>
      <div class="bar-row">
        <div class="bar-label">100 - 500 µs</div>
        <div class="bar-track">
          <div class="bar-fill" style="width: {(lat_100_500 / max(total_events, 1) * 100):.1f}%; background: var(--yellow);"></div>
        </div>
        <div class="bar-value">{lat_100_500}</div>
      </div>
      <div class="bar-row">
        <div class="bar-label">&gt; 500 µs</div>
        <div class="bar-track">
          <div class="bar-fill" style="width: {(lat_over_500 / max(total_events, 1) * 100):.1f}%; background: var(--purple);"></div>
        </div>
        <div class="bar-value">{lat_over_500}</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <h2 class="panel-title">Top Intercepted Tools</h2>
        <span class="mono" style="color: var(--text-muted);">Actions Count</span>
      </div>
      {"".join([f'''
      <div class="bar-row">
        <div class="bar-label" title="{esc(tname)}">{esc(tname)}</div>
        <div class="bar-track">
          <div class="bar-fill" style="width: {(sum(c.values()) / max(total_events, 1) * 100):.1f}%;"></div>
        </div>
        <div class="bar-value">{sum(c.values())}</div>
      </div>''' for tname, c in list(tool_counts.items())[:5]])}
    </div>
  </section>

  <!-- Detailed Audit Trail Table with Search -->
  <section class="table-container">
    <div class="table-toolbar">
      <h2 class="panel-title">Security Event Audit Trail</h2>
      <input type="text" id="searchInput" class="search-input" placeholder="Search by tool, agent, rule, or reason..." onkeyup="filterTable()">
    </div>
    <table id="auditTable">
      <thead>
        <tr>
          <th>Timestamp</th>
          <th>Decision</th>
          <th>Agent ID</th>
          <th>Tool Name</th>
          <th>Category</th>
          <th>Metric Val</th>
          <th>Rule ID</th>
          <th>Reason</th>
          <th>Latency</th>
          <th>Parameters (Redacted)</th>
        </tr>
      </thead>
      <tbody>
        {"".join([f'''
        <tr data-date="{esc(str(e.get("timestamp", ""))[:10])}">
          <td class="mono" style="color: var(--text-muted);">{esc(str(e.get("timestamp", ""))[:19].replace("T", " "))}</td>
          <td>
            <span class="badge badge-{safe_badge_cls(e.get("decision", "allow"))}">
              {esc(e.get("decision", "ALLOW"))}
            </span>
          </td>
          <td class="mono" style="color: var(--cyan);">{esc(e.get("agent_id") or "unassigned")}</td>
          <td class="mono" style="font-weight: 600;">{esc(e.get("tool_name", ""))}</td>
          <td class="mono" style="color: var(--text-muted);">{esc(e.get("category") or "general")}</td>
          <td class="mono" style="color: var(--purple); font-weight: 600;">{f'${e.get("metric_value"):,.2f}' if e.get("metric_value") is not None else "-"}</td>
          <td class="mono" style="color: var(--cyan);">{esc(e.get("rule_id") or "default")}</td>
          <td>{esc(e.get("reason", ""))}</td>
          <td class="mono">{e.get("latency_us", 0):.1f} µs</td>
          <td class="args-cell" title="{esc(json.dumps(e.get("args", {})))}">{esc(json.dumps(e.get("args", {})))}</td>
        </tr>''' for e in reversed(filtered_events[-100:])])}
      </tbody>
    </table>
  </section>

  <script>
    function filterTable() {{
      const query = document.getElementById("searchInput").value.toLowerCase();
      const rows = document.querySelectorAll("#auditTable tbody tr");
      rows.forEach(row => {{
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(query) ? "" : "none";
      }});
    }}

    function filterByDate(dateVal) {{
      const rows = document.querySelectorAll("#auditTable tbody tr");
      if (dateVal === "ALL") {{
        rows.forEach(r => r.style.display = "");
      }} else {{
        rows.forEach(r => {{
          const rDate = r.getAttribute("data-date");
          r.style.display = (rDate === dateVal) ? "" : "none";
        }});
      }}
    }}
  </script>
</body>
</html>
"""
    return html_content
