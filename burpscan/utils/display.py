"""
BurpScan - Display Module
Rich terminal UI components
"""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.rule import Rule
from rich import box


class Display:
    
    SEV_COLORS = {
        'critical': 'bold red',
        'high': 'red',
        'medium': 'yellow',
        'low': 'blue',
        'info': 'dim white'
    }
    
    SEV_EMOJI = {
        'critical': '🔴',
        'high': '🟠',
        'medium': '🟡',
        'low': '🔵',
        'info': '⚪'
    }

    def __init__(self, console=None, verbose=False):
        self.console = console or Console()
        self.verbose = verbose

    def info(self, msg):
        self.console.print(f"  [bold cyan]ℹ[/]  {msg}")

    def success(self, msg):
        self.console.print(f"  [bold green]✔[/]  {msg}")

    def warning(self, msg):
        self.console.print(f"  [bold yellow]⚠[/]  {msg}")

    def error(self, msg):
        self.console.print(f"  [bold red]✖[/]  {msg}")

    def debug(self, msg):
        if self.verbose:
            self.console.print(f"  [dim]DEBUG: {msg}[/]")

    def target_header(self, target, num, total):
        self.console.print()
        self.console.rule(
            f"[bold cyan]Target {num}/{total}[/] — [white]{target}[/]",
            style="cyan"
        )
        self.console.print()

    def scan_summary(self, targets, scan_type, report_format, output):
        """Display pre-scan summary"""
        self.console.print()
        
        table = Table(box=box.ROUNDED, show_header=False, border_style="cyan", 
                      title="[bold cyan]Scan Configuration[/]")
        table.add_column("Key", style="dim", width=20)
        table.add_column("Value", style="white")
        
        table.add_row("Targets", str(len(targets)))
        table.add_row("Scan Type", f"[bold]{scan_type.upper()}[/]")
        table.add_row("Report Format", report_format.upper())
        table.add_row("Output Directory", output)
        
        if len(targets) <= 5:
            table.add_row("Target List", "\n".join(f"• {t}" for t in targets))
        else:
            preview = "\n".join(f"• {t}" for t in targets[:3])
            table.add_row("Target List", f"{preview}\n  [dim]... and {len(targets)-3} more[/]")
        
        self.console.print(table)
        self.console.print()

    def show_findings(self, target, issues, severity_counts, duration):
        """Display findings for a single target"""
        total = len(issues)
        
        if total == 0:
            self.console.print(Panel(
                "  [bold green]✅ No vulnerabilities found[/]",
                title=f"Results for {target[:60]}",
                border_style="green"
            ))
            return

        # Severity summary bar
        parts = []
        for sev in ['critical', 'high', 'medium', 'low', 'info']:
            count = severity_counts.get(sev, 0)
            if count > 0:
                color = self.SEV_COLORS[sev]
                emoji = self.SEV_EMOJI[sev]
                parts.append(f"{emoji} [{color}]{sev.upper()}: {count}[/]")
        
        self.console.print(
            Panel(" | ".join(parts), 
                  title=f"[bold]Findings — {total} issues[/]",
                  border_style="yellow")
        )
        
        # Detailed issues table
        if self.verbose and issues:
            table = Table(box=box.SIMPLE, show_header=True, header_style="bold cyan")
            table.add_column("Severity", width=10)
            table.add_column("Vulnerability", width=40)
            table.add_column("URL", width=50)
            table.add_column("Confidence", width=12)
            
            def severity_sort(x):
                order = ['critical','high','medium','low','info']
                sev = x.get('severity','info').lower()
                try:
                    return order.index(sev)
                except ValueError:
                    return 99

            for issue in sorted(issues, key=severity_sort):
                sev = issue.get('severity', 'info').lower()
                color = self.SEV_COLORS.get(sev, 'white')
                emoji = self.SEV_EMOJI.get(sev, '⚪')
                
                url = issue.get('url', 'N/A')
                if len(url) > 48:
                    url = url[:45] + '...'
                
                table.add_row(
                    f"{emoji} [{color}]{sev.upper()}[/]",
                    issue.get('name', 'Unknown')[:38],
                    url,
                    issue.get('confidence', 'N/A').title()
                )
            
            self.console.print(table)

    def final_summary(self, results, report_files):
        """Display final scan summary"""
        self.console.print()
        self.console.rule("[bold green]Scan Complete[/]", style="green")
        self.console.print()
        
        # Total counts
        total_issues = sum(len(r.get('issues', [])) for r in results)
        total_critical = sum(r.get('severity_counts', {}).get('critical', 0) for r in results)
        total_high = sum(r.get('severity_counts', {}).get('high', 0) for r in results)
        total_medium = sum(r.get('severity_counts', {}).get('medium', 0) for r in results)
        total_low = sum(r.get('severity_counts', {}).get('low', 0) for r in results)
        
        # Summary table
        table = Table(box=box.ROUNDED, title="[bold]Final Summary[/]", border_style="green")
        table.add_column("Metric", style="dim")
        table.add_column("Value", style="bold white")
        
        table.add_row("Targets Scanned", str(len(results)))
        table.add_row("Total Issues", str(total_issues))
        table.add_row("🔴 Critical", f"[bold red]{total_critical}[/]")
        table.add_row("🟠 High", f"[red]{total_high}[/]")
        table.add_row("🟡 Medium", f"[yellow]{total_medium}[/]")
        table.add_row("🔵 Low", f"[blue]{total_low}[/]")
        
        self.console.print(table)
        self.console.print()
        
        # Report files
        if report_files:
            self.console.print("[bold green]📄 Reports Generated:[/]")
            for fmt, path in report_files:
                self.console.print(f"  [cyan]{fmt}[/] → [white]{path}[/]")
        
        self.console.print()
        
        if total_critical > 0 or total_high > 0:
            self.console.print(Panel(
                f"[bold red]⚠ ATTENTION: {total_critical} Critical and {total_high} High severity vulnerabilities found![/]\n"
                "[dim]Immediate remediation recommended.[/]",
                border_style="red"
            ))
