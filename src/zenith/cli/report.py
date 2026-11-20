"""Self-contained static HTML security report generator for Zenith audit logs."""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


def generate_html_report(events: List[Dict[str, Any]], title: str = "Zenith Sentinel Security Report") -> str:
    """Generate a sleek, dark-mode, zero-dependency static HTML audit dashboard."""
    total_events = len(events)
    allow_count = sum(1 for e in events if e.get("decision") == "ALLOW")
    block_count = sum(1 for e in events if e.get("decision") == "BLOCK")
    approval_count = sum(1 for e in events if e.get("decision") == "REQUIRE_APPROVAL")

    block_rate = (block_count / total_events * 100) if total_events > 0 else 0.0
    latencies = [e.get("latency_us", 0.0) for e in events if "latency_us" in e]
    avg_latency = (sum(latencies) / len(latencies)) if latencies else 0.0

    # Bucket latencies
    lat_under_50 = sum(1 for l in latencies if l < 50)
    lat_50_100 = sum(1 for l in latencies if 50 <= l < 100)
    lat_100_500 = sum(1 for l in latencies if 100 <= l < 500)
    lat_over_500 = sum(1 for l in latencies if l >= 500)

    # Tool breakdown
    tool_counts: Dict[str, Dict[str, int]] = {}
    for e in events:
        tname = e.get("tool_name", "unknown")
        dec = e.get("decision", "UNKNOWN")
        if tname not in tool_counts:
            tool_counts[tname] = {"ALLOW": 0, "BLOCK": 0, "REQUIRE_APPROVAL": 0}
        if dec in tool_counts[tname]:
            tool_counts[tname][dec] += 1

    events_json = json.dumps(events, default=str)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title}</title>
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
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 20px;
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
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: var(--text-muted);
      margin-bottom: 8px;
    }}
    .kpi-value {{
      font-size: 28px;
      font-weight: 800;
      letter-spacing: -1px;
      font-family: var(--mono);
    }}
    .kpi-subtext {{
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 4px;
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
    .panel {{
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 24px;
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
    }}
    .table-toolbar {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 16px 20px;
      border-bottom: 1px solid var(--card-border);
      gap: 16px;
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
      padding: 12px 20px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: var(--text-muted);
      background: #0B0F17;
      border-bottom: 1px solid var(--card-border);
    }}
    td {{
      padding: 14px 20px;
      border-bottom: 1px solid var(--card-border);
      vertical-align: middle;
    }}
    tr:hover td {{
      background: var(--card-hover);
    }}
    .badge {{
      display: inline-block;
      padding: 3px 10px;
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
    .mono {{ font-family: var(--mono); font-size: 12px; }}
    .args-cell {{
      max-width: 320px;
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
        <h1>Sentinel Security Dashboard</h1>
        <p>Runtime Action Authorization & Policy Enforcement Telemetry</p>
      </div>
    </div>
    <div class="status-pill">
      <span class="dot"></span>
      <span>RUNTIME ACTIVE</span>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">Total Invocations</div>
      <div class="kpi-value" style="color: var(--cyan);">{total_events:,}</div>
      <div class="kpi-subtext">Tool calls evaluated</div>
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
      <div class="kpi-label">Avg Runtime Overhead</div>
      <div class="kpi-value" style="color: var(--green);">{avg_latency:.1f} µs</div>
      <div class="kpi-subtext">Target: &lt; 2,000 µs (Safe AST)</div>
    </div>
  </section>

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
        <div class="bar-label" title="{tname}">{tname}</div>
        <div class="bar-track">
          <div class="bar-fill" style="width: {(sum(c.values()) / max(total_events, 1) * 100):.1f}%;"></div>
        </div>
        <div class="bar-value">{sum(c.values())}</div>
      </div>''' for tname, c in list(tool_counts.items())[:5]])}
    </div>
  </section>

  <section class="table-container">
    <div class="table-toolbar">
      <h2 class="panel-title">Security Event Audit Trail</h2>
      <input type="text" id="searchInput" class="search-input" placeholder="Search by tool, rule, or reason..." onkeyup="filterTable()">
    </div>
    <table id="auditTable">
      <thead>
        <tr>
          <th>Timestamp</th>
          <th>Decision</th>
          <th>Tool Name</th>
          <th>Rule ID</th>
          <th>Reason</th>
          <th>Latency</th>
          <th>Parameters (Redacted)</th>
        </tr>
      </thead>
      <tbody>
        {"".join([f'''
        <tr>
          <td class="mono" style="color: var(--text-muted);">{e.get("timestamp", "")[:19].replace("T", " ")}</td>
          <td>
            <span class="badge badge-{e.get("decision", "allow").lower().replace("_", "-")}">
              {e.get("decision", "ALLOW")}
            </span>
          </td>
          <td class="mono" style="font-weight: 600;">{e.get("tool_name", "")}</td>
          <td class="mono" style="color: var(--cyan);">{e.get("rule_id") or "default"}</td>
          <td>{e.get("reason", "")}</td>
          <td class="mono">{e.get("latency_us", 0):.1f} µs</td>
          <td class="args-cell" title="{json.dumps(e.get("args", {}))}">{json.dumps(e.get("args", {}))}</td>
        </tr>''' for e in reversed(events[-50:])])}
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
  </script>
</body>
</html>
"""
    return html_content
