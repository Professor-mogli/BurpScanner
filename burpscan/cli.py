#!/usr/bin/env python3
"""
BurpScan CLI — Entry point
Install: pip install -e .
Run:     burpscan scan -u https://target.com
"""

import sys
import os
import click
from rich.console import Console

from burpscan.core.scanner import BurpScanner
from burpscan.core.reporter import ReportGenerator
from burpscan.utils.display import Display
from burpscan.utils.helpers import load_targets_from_file, validate_url, banner

console = Console()


@click.group(invoke_without_command=True)
@click.option('--version', is_flag=True, help='Show version')
@click.pass_context
def cli(ctx, version):
    """
    \b
    ██████╗ ██╗   ██╗██████╗ ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
    ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
    ██████╔╝██║   ██║██████╔╝██████╔╝███████╗██║     ███████║██╔██╗ ██║
    ██╔══██╗██║   ██║██╔══██╗██╔═══╝ ╚════██║██║     ██╔══██║██║╚██╗██║
    ██████╔╝╚██████╔╝██║  ██║██║     ███████║╚██████╗██║  ██║██║ ╚████║
    ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝

    Professional Web Vulnerability Scanner via Burp Suite API

    \b
    AVAILABLE DISCOVERY OPTIONS (Use with 'scan' command):
      --with-katana     Run Katana for deep crawling before scan
      --with-dirsearch  Run Dirsearch for hidden path discovery
      --with-ffuf       Run FFuf for directory fuzzing

    \b
    USAGE EXAMPLES:
      burpscan scan -u https://example.com --with-katana
      burpscan scan -l subdomains.txt --with-dirsearch --with-ffuf
      burpscan scan -u https://example.com -t active --severity high -v
    """
    if version:
        console.print("[bold cyan]BurpScan v1.0.0[/] | [dim]Burp Suite API Client[/]")
        sys.exit(0)
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


# ─────────────────────────────────────────────────────────────────────────────
#  burpscan scan
# ─────────────────────────────────────────────────────────────────────────────
@cli.command()
@click.option('--url',  '-u', help='Single target URL')
@click.option('--list', '-l', 'target_list', help='File with targets (one per line)')
@click.option('--api-url', '-a',
              default='http://127.0.0.1:1337',
              envvar='BURP_API_URL',
              show_default=True,
              help='Burp Suite API URL  [env: BURP_API_URL]')
@click.option('--api-key', '-k',
              envvar='BURP_API_KEY',
              help='Burp Suite API Key  [env: BURP_API_KEY]')
@click.option('--edition', '-e',
              type=click.Choice(['pro', 'enterprise'], case_sensitive=False),
              default='pro',
              envvar='BURP_EDITION',
              show_default=True,
              help='Burp edition  [env: BURP_EDITION]')
@click.option('--scan-type', '-t',
              type=click.Choice(['passive', 'active', 'full', 'crawl-only'], case_sensitive=False),
              default='full',
              show_default=True,
              help='Scan mode')
@click.option('--config', '-c',
              help='Named scan config  (e.g. "Crawl strategy - faster")')
@click.option('--report-format', '-f',
              type=click.Choice(['html', 'json', 'txt', 'all'], case_sensitive=False),
              default='html',
              show_default=True,
              help='Report format')
@click.option('--output', '-o',
              default='./reports',
              show_default=True,
              help='Report output directory')
@click.option('--threads',
              default=5,
              show_default=True,
              help='Parallel scan threads (for multiple targets)')
@click.option('--timeout',
              default=3600,
              show_default=True,
              help='Max scan wait time (seconds)')
@click.option('--poll-interval',
              default=10,
              show_default=True,
              help='Status poll interval (seconds)')
@click.option('--severity',
              type=click.Choice(['info', 'low', 'medium', 'high', 'critical', 'all'],
                                case_sensitive=False),
              default='all',
              show_default=True,
              help='Minimum severity to include in report')
@click.option('--verbose', '-v', is_flag=True, help='Show detailed issue table')
@click.option('--no-banner',      is_flag=True, help='Suppress ASCII banner')
@click.option('--with-katana',    is_flag=True, help='Run Katana for deep crawling before scan')
@click.option('--with-dirsearch', is_flag=True, help='Run Dirsearch for hidden path discovery')
@click.option('--with-ffuf',      is_flag=True, help='Run FFuf for directory fuzzing')
def scan(url, target_list, api_url, api_key, edition, scan_type, config,
         report_format, output, threads, timeout, poll_interval,
         severity, verbose, no_banner, with_katana, with_dirsearch, with_ffuf):
    """
    🎯 Scan target(s) using Burp Suite API

    \b
    Quick examples:
      burpscan scan -u https://example.com --with-katana
      burpscan scan -l subdomains.txt --with-dirsearch
      burpscan scan -u https://example.com -t active --severity high -v

    \b
    Env vars (save once, use always):
      export BURP_API_KEY=your_key_here
      export BURP_API_URL=http://127.0.0.1:1337
    """
    if not no_banner:
        banner(console)

    # ── Load config from file (Override defaults) ───────────────────────────
    import json, pathlib
    config_file = pathlib.Path.home() / '.burpscan' / 'config.json'
    if config_file.exists():
        try:
            cfg = json.loads(config_file.read_text())
            # Prioritize config file if CLI flags are default or empty
            if not api_key: api_key = cfg.get('api_key')
            if api_url == 'http://127.0.0.1:1337': api_url = cfg.get('api_url', api_url)
            if edition == 'pro': edition = cfg.get('edition', edition)
        except Exception:
            pass

    # ── Validate inputs ───────────────────────────────────────────────────
    if not url and not target_list:
        console.print("[bold red]❌ Error:[/] Provide --url or --list")
        sys.exit(1)

    if not api_key:
        console.print(
            "\n[bold red]❌ API key missing![/]\n\n"
            "  Set it once permanently:\n"
            "  [bold cyan]echo 'export BURP_API_KEY=your_key' >> ~/.bashrc && source ~/.bashrc[/]\n\n"
            "  Or pass inline:\n"
            "  [bold cyan]burpscan scan -u https://target.com --api-key YOUR_KEY[/]\n"
        )
        sys.exit(1)

    # ── Load targets ──────────────────────────────────────────────────────
    targets = []
    if url:
        if not validate_url(url):
            console.print(f"[bold red]❌ Invalid URL:[/] {url}")
            sys.exit(1)
        targets.append(url)

    if target_list:
        try:
            file_targets = load_targets_from_file(target_list)
        except FileNotFoundError:
            console.print(f"[bold red]❌ File not found:[/] {target_list}")
            sys.exit(1)
        targets.extend(file_targets)
        console.print(f"[green]✔[/]  Loaded [bold]{len(file_targets)}[/] targets from [cyan]{target_list}[/]")

    targets = list(dict.fromkeys(targets))   # deduplicate, preserve order

    if not targets:
        console.print("[bold red]❌ No valid targets![/]")
        sys.exit(1)

    # ── Discovery Phase ───────────────────────────────────────────────────
    if with_katana or with_dirsearch or with_ffuf:
        import subprocess
        discovery_results = []
        for t in targets:
            if with_katana:
                console.print(f"[bold cyan]🔍 Running Katana on {t}...[/]")
                try:
                    cmd = ["katana", "-u", t, "-silent", "-nc", "-d", "3"]
                    res = subprocess.run(cmd, capture_output=True, text=True)
                    if res.stdout:
                        found = [line.strip() for line in res.stdout.split('\n') if line.strip()]
                        discovery_results.extend(found)
                        console.print(f"  [green]✔[/] Katana found {len(found)} endpoints")
                except FileNotFoundError:
                    console.print("[bold yellow]⚠ Katana not found![/]")
                    console.print("[dim]  Install it for deep crawling: [bold cyan]go install github.com/projectdiscovery/katana/cmd/katana@latest[/]")
                    console.print("[dim]  Falling back to default Burp Crawler...[/]\n")

            if with_dirsearch:
                console.print(f"[bold cyan]🔍 Running Dirsearch on {t}...[/]")
                try:
                    cmd = ["dirsearch", "-u", t, "--format=simple", "--quiet"]
                    res = subprocess.run(cmd, capture_output=True, text=True)
                    if res.stdout:
                        found = [line.strip() for line in res.stdout.split('\n') if line.strip()]
                        discovery_results.extend(found)
                        console.print(f"  [green]✔[/] Dirsearch found {len(found)} paths")
                except FileNotFoundError:
                    console.print("[bold yellow]⚠ Dirsearch not found![/]")
                    console.print("[dim]  Install it for hidden paths: [bold cyan]sudo apt install dirsearch[/] (or pip install dirsearch)")
                    console.print("[dim]  Falling back to default Burp Crawler...[/]\n")

            if with_ffuf:
                console.print(f"[bold cyan]🔍 Running FFuf on {t}...[/]")
                try:
                    # Using a common wordlist path for FFuf
                    wordlist = "/usr/share/wordlists/dirb/common.txt"
                    if os.path.exists(wordlist):
                        cmd = ["ffuf", "-u", f"{t.rstrip('/')}/FUZZ", "-w", wordlist, "-s", "-mc", "200,301,302"]
                        res = subprocess.run(cmd, capture_output=True, text=True)
                        if res.stdout:
                            found = [line.strip() for line in res.stdout.split('\n') if line.strip()]
                            # FFuf output needs more parsing, but this is a start
                            discovery_results.extend([f"{t.rstrip('/')}/{f}" for f in found])
                            console.print(f"  [green]✔[/] FFuf found {len(found)} endpoints")
                    else:
                        console.print(f"[yellow]⚠ Wordlist not found at {wordlist}, skipping FFuf...[/]")
                except FileNotFoundError:
                    console.print("[bold yellow]⚠ FFuf not found![/]")
                    console.print("[dim]  Install it for fuzzing: [bold cyan]sudo apt install ffuf[/]")
                    console.print("[dim]  Falling back to default Burp Crawler...[/]\n")

    # ── Init scanner ──────────────────────────────────────────────────────
    display = Display(console, verbose)
    scanner = BurpScanner(
        api_url=api_url,
        api_key=api_key,
        scan_type=scan_type,
        scan_config=config,
        timeout=timeout,
        poll_interval=poll_interval,
        display=display,
        edition=edition.lower(),
    )

    # ── Connection check ──────────────────────────────────────────────────
    display.info(f"Connecting to Burp Suite [bold]{edition.title()}[/] → [cyan]{api_url}[/]")
    if not scanner.test_connection():
        console.print(
            "\n[bold red]❌ Cannot connect to Burp Suite API![/]\n"
            "  • Burp Suite khula hai?\n"
            "  • Settings → Suite → REST API → Service running ✅ ?\n"
            f"  • API URL sahi hai? ({api_url})\n"
            "  • API key sahi hai?\n"
        )
        sys.exit(1)
    display.success("Connected ✔")

    os.makedirs(output, exist_ok=True)
    display.scan_summary(targets, scan_type, report_format, output)

    # ── Run scans ─────────────────────────────────────────────────────────
    all_results = []

    try:
        if threads > 1 and len(targets) > 1:
            from concurrent.futures import ThreadPoolExecutor, as_completed
            with ThreadPoolExecutor(max_workers=min(threads, len(targets))) as ex:
                futures = {
                    ex.submit(scanner.scan_target, t, i + 1, len(targets)): t
                    for i, t in enumerate(targets)
                }
                for future in as_completed(futures):
                    try:
                        result = future.result()
                        if result:
                            all_results.append(result)
                    except Exception as e:
                        display.error(f"Scan failed: {e}")
        else:
            for i, t in enumerate(targets):
                result = scanner.scan_target(t, i + 1, len(targets))
                if result:
                    all_results.append(result)
    except KeyboardInterrupt:
        console.print("\n[bold yellow]⚠ Scan interrupted by user (Ctrl+C)[/]")
        if scanner.last_scan_id:
            # 1. Option to fetch results
            if click.confirm(f"  Fetch issues found so far for Task ID {scanner.last_scan_id}?", default=True):
                scanner.fetch_and_display_report(scanner.last_scan_id)
            
            # 2. Option to kill the scan in Burp Suite to save resources
            if click.confirm(f"  Stop/Cancel this scan in Burp Suite backend to save resources?", default=True):
                if scanner.cancel_scan(scanner.last_scan_id):
                    console.print(f"[green]✔[/] Scan Task {scanner.last_scan_id} cancelled in Burp Suite.")
                else:
                    console.print("[red]❌ Could not cancel scan in Burp Suite. Please check GUI Dashboard.[/]")
        
        sys.exit(0)

    if not all_results:
        console.print("[bold red]❌ No results obtained![/]")
        sys.exit(1)

    # ── Severity filter ───────────────────────────────────────────────────
    if severity != 'all':
        order = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
        min_lvl = order.get(severity.lower(), 0)
        for r in all_results:
            r['issues'] = [
                i for i in r.get('issues', [])
                if order.get(i.get('severity', 'info').lower(), 0) >= min_lvl
            ]

    # ── Generate reports ──────────────────────────────────────────────────
    display.info("Generating reports...")
    reporter = ReportGenerator(output_dir=output)
    report_files = []

    if report_format in ('html', 'all'):
        report_files.append(('HTML', reporter.generate_html(all_results, targets)))
    if report_format in ('json', 'all'):
        report_files.append(('JSON', reporter.generate_json(all_results, targets)))
    if report_format in ('txt', 'all'):
        report_files.append(('TXT',  reporter.generate_txt(all_results, targets)))

    display.final_summary(all_results, report_files)


# ─────────────────────────────────────────────────────────────────────────────
#  burpscan status
# ─────────────────────────────────────────────────────────────────────────────
@cli.command()
@click.option('--api-url', '-a', default='http://127.0.0.1:1337', envvar='BURP_API_URL')
@click.option('--api-key', '-k', envvar='BURP_API_KEY')
@click.option('--edition', '-e',
              type=click.Choice(['pro', 'enterprise']), default='pro', envvar='BURP_EDITION')
def status(api_url, api_key, edition):
    """📊 List running / completed scans"""
    banner(console)
    if not api_key:
        console.print("[red]❌ API key required.  Set BURP_API_KEY env variable.[/]")
        sys.exit(1)
    scanner = BurpScanner(api_url=api_url, api_key=api_key,
                          display=Display(console), edition=edition)
    scanner.show_status()


# ─────────────────────────────────────────────────────────────────────────────
#  burpscan get-report <scan_id>
# ─────────────────────────────────────────────────────────────────────────────
@cli.command()
@click.option('--api-url', '-a', default='http://127.0.0.1:1337', envvar='BURP_API_URL')
@click.option('--api-key', '-k', envvar='BURP_API_KEY')
@click.option('--edition', '-e',
              type=click.Choice(['pro', 'enterprise']), default='pro', envvar='BURP_EDITION')
@click.argument('scan_id')
def get_report(api_url, api_key, edition, scan_id):
    """📄 Fetch issues for a specific scan/task ID"""
    banner(console)
    if not api_key:
        console.print("[red]❌ API key required.[/]")
        sys.exit(1)
    scanner = BurpScanner(api_url=api_url, api_key=api_key,
                          display=Display(console, verbose=True), edition=edition)
    scanner.fetch_and_display_report(scan_id)


# ─────────────────────────────────────────────────────────────────────────────
#  burpscan list-configs
# ─────────────────────────────────────────────────────────────────────────────
@cli.command()
@click.option('--api-url', '-a', default='http://127.0.0.1:1337', envvar='BURP_API_URL')
@click.option('--api-key', '-k', envvar='BURP_API_KEY')
@click.option('--edition', '-e',
              type=click.Choice(['pro', 'enterprise']), default='pro', envvar='BURP_EDITION')
def list_configs(api_url, api_key, edition):
    """⚙️  Show available Burp scan configurations"""
    banner(console)
    if not api_key:
        console.print("[red]❌ API key required.[/]")
        sys.exit(1)
    scanner = BurpScanner(api_url=api_url, api_key=api_key,
                          display=Display(console), edition=edition)
    scanner.list_scan_configurations()


# ─────────────────────────────────────────────────────────────────────────────
#  burpscan setup  ← NEW: saves API key permanently
# ─────────────────────────────────────────────────────────────────────────────
@cli.command()
@click.option('--api-key', '-k', prompt='Burp Suite API Key', help='Your Burp API key')
@click.option('--api-url', '-a', default='http://127.0.0.1:1337',
              prompt='Burp API URL', show_default=True, help='Burp API URL')
@click.option('--edition', '-e',
              type=click.Choice(['pro', 'enterprise']),
              default='pro', prompt='Burp edition', show_default=True)
def setup(api_key, api_url, edition):
    """
    💾 Save API key & config permanently to ~/.burpscan

    \b
    Run once:
      burpscan setup
    Then never type --api-key again!
    """
    import json, pathlib

    config_dir  = pathlib.Path.home() / '.burpscan'
    config_file = config_dir / 'config.json'
    config_dir.mkdir(exist_ok=True)

    cfg = {
        'api_key': api_key,
        'api_url': api_url,
        'edition': edition,
    }
    config_file.write_text(json.dumps(cfg, indent=2))
    config_file.chmod(0o600)   # only owner can read

    console.print(f"\n[bold green]✔  Config saved to {config_file}[/]")
    console.print("\nAb sirf itna likhna hai:")
    console.print(f"  [bold cyan]burpscan scan -u https://target.com[/]\n")

    # Also write export lines to shell rc files
    rc_line_key = f'\nexport BURP_API_KEY={api_key}'
    rc_line_url = f'\nexport BURP_API_URL={api_url}'
    rc_line_edi = f'\nexport BURP_EDITION={edition}'

    shell  = os.environ.get('SHELL', '')
    rcfile = pathlib.Path.home() / ('.zshrc' if 'zsh' in shell else '.bashrc')

    try:
        # Always append new export lines to ensure they are the ones loaded last
        with open(rcfile, 'a') as f:
            f.write(rc_line_key + rc_line_url + rc_line_edi + '\n')
        
        console.print(f"[green]✔[/]  Export lines added to [cyan]{rcfile}[/]")
        console.print(f"[dim]  Run:  source {rcfile}[/]")
    except Exception as e:
        console.print(f"[yellow]⚠  Could not update {rcfile}: {e}[/]")
        console.print(f"[dim]  Manually add to your shell rc:\n"
                      f"  export BURP_API_KEY={api_key}\n"
                      f"  export BURP_API_URL={api_url}[/]")


def main():
    """
    Entry point called by pip-installed 'burpscan' command.
    Prioritizes ~/.burpscan/config.json over environment variables.
    """
    import json, pathlib

    config_file = pathlib.Path.home() / '.burpscan' / 'config.json'
    if config_file.exists():
        try:
            cfg = json.loads(config_file.read_text())
            for env_key, cfg_key in [('BURP_API_KEY', 'api_key'),
                                      ('BURP_API_URL', 'api_url'),
                                      ('BURP_EDITION', 'edition')]:
                # Force override environment variables with config values
                if cfg.get(cfg_key):
                    os.environ[env_key] = cfg[cfg_key]
        except Exception:
            pass

    cli()


if __name__ == '__main__':
    main()
