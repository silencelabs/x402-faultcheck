import json
from rich.console import Console
from rich.table import Table

console = Console()


def print_scorecard(target: str, results: list[dict], json_out: str | None = None) -> int:
    table = Table(title=f"x402-faultcheck v0.2.0 | target: {target}")
    table.add_column("Case", style="bold")
    table.add_column("Protocol")
    table.add_column("Settlement")
    table.add_column("Delivery")
    table.add_column("Contract")
    table.add_column("Notes")

    matched = 0
    for r in results:
        if r["matched"]:
            matched += 1
            contract_str = "[green]MATCH[/green]"
        else:
            contract_str = "[red]DRIFT[/red]"

        table.add_row(
            r["id"],
            r["protocol"],
            r["settlement"],
            r["delivery"],
            contract_str,
            r["notes"],
        )

    console.print(table)
    console.print(
        f"\nSummary: [bold]{matched}/{len(results)}[/bold] matched expected contract\n"
    )

    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump({"target": target, "matched": matched, "total": len(results), "results": results}, f, indent=2)
        console.print(f"Wrote JSON report to {json_out}\n")

    return 0 if matched == len(results) else 1