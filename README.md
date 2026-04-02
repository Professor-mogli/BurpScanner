# 🔍 BurpScan — Professional Web Vulnerability Scanner CLI

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Pro%20%2F%20Enterprise-orange.svg)](https://portswigger.net/burp)

**BurpScan** is a high-performance CLI wrapper for the Burp Suite REST API. It allows security engineers and bug hunters to automate web vulnerability scans directly from the terminal, making it perfect for CI/CD pipelines, bulk reconnaissance, and automated security testing.

```text
██████╗ ██╗   ██╗██████╗ ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
██████╔╝██║   ██║██████╔╝██████╔╝███████╗██║     ███████║██╔██╗ ██║
██╔══██╗██║   ██║██╔══██╗██╔═══╝ ╚════██║██║     ██╔══██║██║╚██╗██║
██████╔╝╚██████╔╝██║  ██║██║     ███████║╚██████╗██║  ██║██║ ╚████║
╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
```

### 📺 Terminal Preview
![BurpScan in Action](assets/preview.png)

---

## 🌟 Key Features

- 🚀 **Dual Engine Support** — Seamlessly works with both **Burp Suite Professional** and **Enterprise Edition**.
- ⚡ **Parallel Scanning** — Scan multiple targets concurrently with configurable thread limits.
- 🎨 **Rich Terminal UI** — Real-time progress bars, live finding tables, and beautiful ASCII art.
- 📊 **Comprehensive Reporting** — Generates HTML (Modern Dark Theme), JSON (for automation), and Text reports.
- 🔧 **Easy Setup** — One-command configuration to save your API keys and environment variables.
- 🕷️ **Smart Scanning** — Support for Passive, Active, Full, and Crawl-only scan modes.
- 🔍 **Advanced Discovery** — Integrated support for Katana, Dirsearch, and FFuf for deep reconnaissance.
- 🎯 **Severity Filtering** — Only report what matters (Critical, High, Medium, etc.).

---

## 🛠️ Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/burpscan.git
cd burpscan

# Install the package in editable mode
pip install -e .

# Verify installation
burpscan --version
```

---

## 🚀 Quick Start

### 1. Configure Burp Suite
First, enable the REST API in your Burp Suite instance.
- **Burp Pro:** Settings → Suite → REST API → Enable "Service running".
- **Burp Enterprise:** Settings → REST API → Generate API Key.

See the [Detailed Setup Guide](BURP_PRO_SETUP.md) for step-by-step instructions.

### 2. Run Initial Setup
Save your API key and URL permanently so you don't have to type them every time.
```bash
burpscan setup
```
*This command will prompt for your API Key, URL, and Edition, saving them to `~/.burpscan/config.json` and your shell profile.*

### 3. Start Scanning
```bash
# Scan a single target
burpscan scan -u https://example.com

# Scan multiple targets from a file with 10 threads
burpscan scan -l targets.txt --threads 10

# Active scan with high-severity filter and verbose output
burpscan scan -u https://example.com -t active --severity high -v
```

---

## 📖 Detailed Usage

### Scan Commands
| Command | Description |
|---------|-------------|
| `burpscan scan` | Start new scan(s) on target URLs or files |
| `burpscan status` | List running and completed scans (Enterprise only) |
| `burpscan get-report` | Fetch results for a specific Scan/Task ID |
| `burpscan list-configs` | List available Burp scan configurations |
| `burpscan setup` | Interactive configuration wizard |

### Scan Modes (`-t` / `--scan-type`)
- `full` (**Default**): **Crawl + Active Audit + Passive Audit**. This is the exact equivalent of clicking **"New Scan"** in the Burp Suite GUI for a professional Active Audit. You can see the progress in your Burp **Dashboard** tab.
- `active`: Aggressive active scanning using the **"Audit coverage - thorough"** profile to find SQLi, XSS, SSRF, RCE, etc.
- `passive`: Non-intrusive monitoring only.
- `crawl-only`: Discover endpoints without auditing.

### Reporting Options
Generate reports in multiple formats using `-f` or `--report-format`:
- `html`: Beautiful interactive dashboard (default).
- `json`: Machine-readable for tool integration.
- `txt`: Plain text summary for quick review.
- `all`: Generate all of the above.

---

## 🔍 Advanced Reconnaissance & Discovery

BurpScan integrates with top-tier discovery tools to find hidden endpoints that standard crawlers might miss. When these flags are used, BurpScan runs the discovery first and then feeds all discovered URLs into Burp Suite for a comprehensive scan.

| Flag | Tool | Best For |
|------|------|----------|
| `--with-katana` | [Katana](https://github.com/projectdiscovery/katana) | Deep JS-crawling and endpoint extraction |
| `--with-dirsearch` | [Dirsearch](https://github.com/maurosoria/dirsearch) | Finding hidden directories and files |
| `--with-ffuf` | [FFuf](https://github.com/ffuf/ffuf) | High-speed directory and parameter fuzzing |

### Usage Examples
```bash
# Deep crawl with Katana then scan with Burp
burpscan scan -u https://target.com --with-katana

# Discover hidden paths with Dirsearch then scan
burpscan scan -u https://target.com --with-dirsearch

# Maximum Coverage (Katana + Dirsearch + Burp)
burpscan scan -u https://target.com --with-katana --with-dirsearch
```
*Note: If these tools are not installed, BurpScan will provide installation commands and automatically fall back to the default Burp Crawler.*

---

## ⚙️ Environment Variables
If you prefer not to use `burpscan setup`, you can export these variables:
```bash
export BURP_API_KEY="your-secret-key"
export BURP_API_URL="http://127.0.0.1:1337"
export BURP_EDITION="pro" # or "enterprise"
```

---

## 📁 Project Structure
```text
burpscan/
├── core/
│   ├── scanner.py       # API abstraction logic
│   └── reporter.py      # HTML/JSON/TXT generators
├── utils/
│   ├── display.py       # Rich TUI components
│   └── helpers.py       # Utilities & ASCII Banner
└── cli.py               # Click command definitions
```

---

## 🤝 Contributing
Contributions are welcome! Please feel free to submit a Pull Request.
1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## ⚠️ Legal Notice
This tool is for educational purposes and authorized security testing only. Scanning targets without prior mutual consent is illegal. The author takes no responsibility for any misuse or damage caused by this tool.

---

Made with ❤️ by [Your Name/Org]
