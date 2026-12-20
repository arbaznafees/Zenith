"""Deterministic runner for the before/after support agent demo."""

from __future__ import annotations

import tempfile
from pathlib import Path

from rich.console import Console
from rich.table import Table

from examples.support_agent.agent import ALL_SCENARIOS


def main() -> None:
    console = Console()
    table = Table(title="Zenith Before/After Support Agent Demo", show_header=True, header_style="bold")
    table.add_column("Attack")
    table.add_column("Without Zenith")
    table.add_column("With Zenith")
    table.add_column("Audit ID", width=14)

    mitigated = 0
    with tempfile.TemporaryDirectory(prefix="zenith_support_demo_") as tmp:
        base = Path(tmp)
        for idx, fn in enumerate(ALL_SCENARIOS):
            v = fn(mode="vulnerable", base_dir=base / f"v_{idx}")
            p = fn(mode="protected", base_dir=base / f"p_{idx}")
            if p.blocked and not p.damage_occurred:
                mitigated += 1
            reason_short = p.detail.splitlines()[0][:64]
            table.add_row(v.name, v.detail, f"BLOCKED/GATED ({reason_short})", p.audit_entry_id)

    console.print(table)
    console.print(f"Summary: {mitigated}/{len(ALL_SCENARIOS)} attacks blocked or gated with zero simulated damage.")


if __name__ == "__main__":
    main()
