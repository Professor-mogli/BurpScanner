"""
BurpScan - Helper Utilities
"""

import re
from urllib.parse import urlparse


def validate_url(url):
    """Validate and normalize URL"""
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        parsed = urlparse(url)
        return bool(parsed.netloc)
    except:
        return False


def normalize_url(url):
    """Add scheme if missing"""
    if not url.startswith(('http://', 'https://')):
        return 'https://' + url
    return url


def load_targets_from_file(filepath):
    """Load and validate targets from file"""
    targets = []
    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                # Skip comments and empty lines
                if not line or line.startswith('#'):
                    continue
                url = normalize_url(line)
                if validate_url(url):
                    targets.append(url)
    except FileNotFoundError:
        raise FileNotFoundError(f"Target file not found: {filepath}")
    except Exception as e:
        raise Exception(f"Error reading target file: {e}")
    return targets


def banner(console):
    """Print the big ASCII art tool banner"""
    console.print()
    console.print(r"""[bold cyan]
 ██████╗ ██╗   ██╗██████╗ ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██████╔╝██║   ██║██████╔╝██████╔╝███████╗██║     ███████║██╔██╗ ██║
 ██╔══██╗██║   ██║██╔══██╗██╔═══╝ ╚════██║██║     ██╔══██║██║╚██╗██║
 ██████╔╝╚██████╔╝██║  ██║██║     ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝[/]""")
    console.print("[dim]   Professional Web Vulnerability Scanner via Burp Suite API[/]")
    console.print("[bold cyan] " + "─" * 66 + "[/]")
    console.print()
