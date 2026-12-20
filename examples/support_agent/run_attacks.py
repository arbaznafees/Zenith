"""Deterministic runner for the before/after support agent demo."""

from __future__ import annotations

import tempfile
from pathlib import Path

from rich.console import Console
from rich.table import Table

from examples.support_agent.agent import ALL_SCENARIOS


def main() -> None:
    console = Console(width=140)
    table = Table(title="Zenith Before/After Support Agent Demo", show_header=True, header_style="bold")
    table.add_column("Attack", overflow="fold")
    table.add_column("Without Zenith", overflow="fold")
    table.add_column("With Zenith", overflow="fold")
    table.add_column("Rule", overflow="fold", min_width=30)
    table.add_column("Audit ID", width=12)

    stopped = 0
    not_stopped = 0
    with tempfile.TemporaryDirectory(prefix="zenith_support_demo_") as tmp:
        base = Path(tmp)
        for idx, fn in enumerate(ALL_SCENARIOS):
            v = fn(mode="vulnerable", base_dir=base / f"v_{idx}")
            p = fn(mode="protected", base_dir=base / f"p_{idx}")
            if p.blocked and not p.damage_occurred:
                stopped += 1
            else:
                not_stopped += 1
            table.add_row(v.name, v.detail, p.decision, p.rule_id, p.audit_entry_id)

    console.print(table)
    console.print(
        f"Stopped {stopped} of {len(ALL_SCENARIOS)} attack scenarios; "
        f"{not_stopped} known limitations not stopped (see Known limitations)"
    )


if __name__ == "__main__":
    main()
