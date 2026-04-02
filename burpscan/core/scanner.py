"""
BurpScan - Core Scanner Module
Supports BOTH Burp Suite Professional AND Enterprise REST APIs

========================================================
 BURP SUITE PRO REST API  (default, port 1337)
========================================================
  Base URL  : http://127.0.0.1:1337/<API_KEY>/v0.1
  Auth      : API key is embedded in the URL path itself
  Endpoints :
    GET  /                                → API docs / health check
    GET  /knowledge_base/issue_definitions → All known issue types
    POST /scan                            → Start active scan
    GET  /scan                            → List all scans + status
    GET  /scan/<task_id>                  → Single scan status
    GET  /scan/<task_id>/issues           → Issues found in scan
    DELETE /scan/<task_id>               → Cancel / delete scan

  Scan POST body example:
    {
      "urls": ["https://target.com"],
      "scope": {
        "include": [{"rule": "https://target.com"}],
        "exclude": []
      },
      "scan_configurations": [{"name": "Crawl strategy - fastest"}],
      "resource_pool": {"name": "Default resource pool"},
      "application_logins": []
    }

  Issue severity values: "high", "medium", "low", "info"
  Scan status values   : "running", "pausing", "paused",
                         "succeeded", "failed", "cancelled"

========================================================
 BURP SUITE ENTERPRISE REST API  (port 8080)
========================================================
  Base URL  : http://<host>:8080/api/v1
  Auth      : Authorization: token <API_KEY> header
  Endpoints :
    POST /scan                   → Start scan
    GET  /scan/{id}              → Scan status
    GET  /scan/{id}/issue-events → Issues
    GET  /scan-configurations    → List configs
"""

import requests
import time
import json
from datetime import datetime
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.table import Table


# ── Named scan configs available in Burp Suite Pro ──────────────────────────
BURP_PRO_NAMED_CONFIGS = [
    "Crawl strategy - fastest",
    "Crawl strategy - faster",
    "Crawl strategy - fast",
    "Crawl strategy - most complete",
    "Audit checks - critical issues only",
    "Audit checks - all except time-based detection methods",
    "Audit checks - all except Java input validation",
    "Audit coverage - thorough",
    "Audit coverage - maximum",
    "Never stop audit due to application errors",
    "Never stop crawl due to application errors",
]


class BurpScanner:

    def __init__(self, api_url, api_key=None, scan_type='full', scan_config=None,
                 timeout=3600, poll_interval=10, display=None, edition='pro'):
        """
        edition: 'pro'        → Burp Suite Professional (default)
                 'enterprise' → Burp Suite Enterprise / DAST
        """
        self.api_key    = api_key
        self.scan_type  = scan_type
        self.scan_config = scan_config
        self.timeout    = timeout
        self.poll_interval = poll_interval
        self.display    = display
        self.edition    = edition
        self.last_scan_id = None
        self.session    = requests.Session()
        self.session.headers.update({'Content-Type': 'application/json',
                                     'Accept': 'application/json'})

        # ── Build correct base URL depending on edition ──────────────────
        base = api_url.rstrip('/')

        if edition == 'pro':
            # Pro embeds the key in the URL path
            # http://127.0.0.1:1337/<key>/v0.1
            self.base_url = f"{base}/{api_key}/v0.1/"
        else:
            # Enterprise uses Authorization header
            self.base_url = f"{base}/api/v1"
            self.session.headers['Authorization'] = f'token {api_key}'

    # ── Low-level HTTP helpers ────────────────────────────────────────────

    def _get(self, endpoint, params=None):
        url = f"{self.base_url.rstrip('/')}/{endpoint.lstrip('/')}"
        try:
            r = self.session.get(url, params=params, timeout=30)
            r.raise_for_status()
            return r.json() if r.content else {}
        except requests.ConnectionError:
            raise ConnectionError(f"Cannot connect to {url}")
        except requests.HTTPError as e:
            raise Exception(f"HTTP {e.response.status_code}: {e.response.text[:200]}")

    def _post(self, endpoint, data=None):
        url = f"{self.base_url.rstrip('/')}/{endpoint.lstrip('/')}"
        try:
            r = self.session.post(url, json=data, timeout=30)
            r.raise_for_status()
            # Return both JSON and response object for headers
            body = r.json() if r.content else {}
            return body, r
        except requests.ConnectionError:
            raise ConnectionError(f"Cannot connect to {url}")
        except requests.HTTPError as e:
            raise Exception(f"HTTP {e.response.status_code}: {e.response.text[:200]}")

    def _delete(self, endpoint):
        url = f"{self.base_url.rstrip('/')}/{endpoint.lstrip('/')}"
        try:
            r = self.session.delete(url, timeout=30)
            return r.status_code in (200, 204)
        except Exception:
            return False

    # ── Connection test ───────────────────────────────────────────────────

    def test_connection(self):
        """Returns True if Burp API is reachable and key is valid."""
        try:
            if self.edition == 'pro':
                # Pro embeds key in URL, so just check if root / returns 200
                url = f"{self.base_url.rstrip('/')}/"
                r = self.session.get(url, timeout=10)
                r.raise_for_status()
            else:
                self._get('/scan-configurations')
            return True
        except Exception as e:
            if self.display:
                self.display.debug(f"Connection test failed: {e}")
            return False

    # ── Start scan ────────────────────────────────────────────────────────

    def start_scan(self, target_url):
        """
        POST /scan  →  returns task_id (Pro) or scan id (Enterprise)
        """
        if self.edition == 'pro':
            return self._start_scan_pro(target_url)
        else:
            return self._start_scan_enterprise(target_url)

    def _start_scan_pro(self, target_url):
        """
        Burp Suite Pro scan payload.
        Docs: http://127.0.0.1:1337/<key>/v0.1  (self-documenting)
        """
        # Choose named configurations based on scan_type
        configs = []
        if self.scan_config:
            configs = [{"name": self.scan_config, "type": "NamedConfiguration"}]
        elif self.scan_type == 'passive':
            configs = [{"name": "Crawl strategy - faster", "type": "NamedConfiguration"}]
        elif self.scan_type == 'crawl-only':
            configs = [{"name": "Crawl strategy - fastest", "type": "NamedConfiguration"}]
        elif self.scan_type == 'active':
            configs = [
                {"name": "Crawl strategy - faster", "type": "NamedConfiguration"},
                {"name": "Audit coverage - thorough", "type": "NamedConfiguration"},
            ]
        else:  # full
            configs = [
                {"name": "Crawl strategy - faster", "type": "NamedConfiguration"},
                {"name": "Audit checks - all except time-based detection methods", "type": "NamedConfiguration"},
            ]

        payload = {
            "urls": [target_url],
            "scan_configurations": configs
        }

        # Remove optional fields for maximum compatibility
        # if self.scan_type == 'passive':
        #    payload["scan_callback"] = None

        result_body, resp = self._post('/scan', payload)
        
        # Pro returns {"task_id": 1} OR a Location header: /v0.1/scan/1
        task_id = result_body.get('task_id') or result_body.get('id')
        
        if task_id is None and 'Location' in resp.headers:
            # Extract ID from /v0.1/scan/1
            location = resp.headers['Location']
            task_id = location.split('/')[-1]

        if task_id is None:
            raise Exception(f"No task_id in response or Location header. Body: {result_body}")
            
        return str(task_id)

    def _start_scan_enterprise(self, target_url):
        """Burp Suite Enterprise scan payload."""
        payload = {
            "urls": [target_url],
            "scope": {
                "type": "SimpleScope",
                "include": [{"rule": target_url}],
                "exclude": []
            },
            "crawl_configuration": {
                "maximum_crawl_depth": 10,
                "maximum_crawl_requests": 5000
            }
        }
        if self.scan_config:
            payload["scan_configurations"] = [{"name": self.scan_config}]

        result_body, resp = self._post('/scan', payload)
        scan_id = result_body.get('id') or result_body.get('scan_id')
        
        if scan_id is None and 'Location' in resp.headers:
            scan_id = resp.headers['Location'].split('/')[-1]

        if scan_id is None:
            raise Exception(f"No scan id in response. Body: {result_body}")
            
        return str(scan_id)

    # ── Poll scan status ──────────────────────────────────────────────────

    def get_scan_status(self, scan_id):
        if self.edition == 'pro':
            try:
                # Some versions/configs support GET /scan to list all
                data = self._get('/scan')
                if isinstance(data, list):
                    for s in data:
                        if str(s.get('task_id')) == str(scan_id):
                            return s
            except Exception:
                pass
            
            # Fallback to direct task endpoint
            return self._get(f'/scan/{scan_id}')
        else:
            return self._get(f'/scan/{scan_id}')

    def _parse_status_pro(self, status_data):
        """
        Burp Pro scan object fields:
          task_id, status, scan_metrics { ... }
        """
        # API field is 'status', fallback to 'scan_status'
        status = (status_data.get('status') or status_data.get('scan_status', 'unknown')).lower()
        metrics = status_data.get('scan_metrics', {})
        
        crawl_done = metrics.get('crawl_requests_made', 0)
        crawl_queued = metrics.get('crawl_requests_queued', 0)
        audit_done = metrics.get('audit_queue_items_completed', 0)
        audit_waiting = metrics.get('audit_queue_items_waiting', 0)
        issues = metrics.get('issue_events', 0)

        # Estimate progress %
        if crawl_queued + crawl_done > 0:
            crawl_pct = int(crawl_done / max(crawl_done + crawl_queued, 1) * 100)
        else:
            crawl_pct = 0

        if audit_done + audit_waiting > 0:
            audit_pct = int(audit_done / max(audit_done + audit_waiting, 1) * 100)
        else:
            audit_pct = 0

        return status, crawl_pct, audit_pct, issues

    def wait_for_scan(self, scan_id, target, scan_num, total_scans):
        """Poll until scan finishes. Returns (final_status, status_data)."""
        start_time = time.time()
        last_pct   = -1
        last_phase = ''

        with Progress(
            SpinnerColumn(),
            TextColumn(f"[bold cyan]{target[:45]}"),
            BarColumn(bar_width=28),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("• [dim]{task.description}"),
            TimeElapsedColumn(),
            console=self.display.console,
            transient=True
        ) as prog:
            task = prog.add_task("Starting...", total=100)

            while True:
                if time.time() - start_time > self.timeout:
                    self.display.warning(f"Timeout reached for {target}")
                    return 'failed', {}

                try:
                    sd = self.get_scan_status(scan_id)
                except Exception as e:
                    self.display.error(f"Poll error: {e}")
                    time.sleep(self.poll_interval)
                    continue

                if self.edition == 'pro':
                    status, crawl_pct, audit_pct, n_issues = self._parse_status_pro(sd)
                    if audit_pct > 0:
                        overall = int((crawl_pct + audit_pct) / 2)
                        phase = f"Auditing {audit_pct}% | Issues: {n_issues}"
                    else:
                        overall = crawl_pct // 2
                        phase = f"Crawling {crawl_pct}% | Issues: {n_issues}"
                else:
                    status = (sd.get('status') or sd.get('scan_status', 'unknown')).lower()
                    metrics = sd.get('scan_metrics', {})
                    crawl_pct = metrics.get('crawl_progress', 0)
                    audit_pct = metrics.get('audit_progress', 0)
                    overall = int((crawl_pct + audit_pct) / 2)
                    phase = f"Crawl {crawl_pct}% | Audit {audit_pct}%"

                if overall != last_pct or phase != last_phase:
                    prog.update(task, completed=overall, description=phase)
                    last_pct, last_phase = overall, phase

                if status in ('succeeded', 'failed', 'cancelled'):
                    prog.update(task, completed=100)
                    return status, sd

                time.sleep(self.poll_interval)

    # ── Fetch issues ──────────────────────────────────────────────────────

    def get_scan_issues(self, scan_id):
        """Returns list of normalised issue dicts."""
        try:
            if self.edition == 'pro':
                return self._issues_pro(scan_id)
            else:
                return self._issues_enterprise(scan_id)
        except Exception as e:
            self.display.warning(f"Could not fetch issues: {e}")
            return []

    def _issues_pro(self, scan_id):
        """
        In Burp Pro, issues are part of the GET /scan/{task_id} response
        within the 'issue_events' list.
        """
        data = self.get_scan_status(scan_id)
        issues = []
        
        events = data.get('issue_events', [])
        for event in events:
            if event.get('type') != 'issue_found':
                continue
            
            item = event.get('issue', {})
            sev = item.get('severity', 'info').lower()
            conf = item.get('confidence', 'tentative')
            url = item.get('origin', '') + item.get('path', '')

            # Strip HTML tags
            desc = self._strip_html(item.get('description', '') or item.get('issue_background', ''))
            rem  = self._strip_html(item.get('remediation', '') or item.get('remediation_background', ''))

            # Extract evidence
            evidence = []
            for ev in item.get('evidence', [])[:3]:
                req_resp = ev.get('request_response', {})
                # Burp Pro response highlights are slightly different
                for seg in req_resp.get('response_highlights', []):
                    # In some versions it's 'data', in others we need to slice 'response'
                    snip = seg.get('data', '')
                    if snip:
                        evidence.append(snip[:300])
                
            issues.append({
                'name':        item.get('name', 'Unknown Issue'),
                'severity':    sev,
                'confidence':  conf,
                'description': desc[:600],
                'remediation': rem[:400],
                'url':         url,
                'type_index':  item.get('type_index', 0),
                'evidence':    evidence,
                'serial_number': item.get('serial_number', ''),
            })
        return issues

    def _issues_enterprise(self, scan_id):
        """GET /scan/{id}/issue-events  (Enterprise format)"""
        data = self._get(f'/scan/{scan_id}/issue-events')
        issues = []
        for event in data.get('issue_events', []):
            if event.get('type') != 'issue_found':
                continue
            issue = event.get('issue', {})
            sev = issue.get('severity', 'info').lower()
            url = issue.get('origin', '') + issue.get('path', '')
            evidence = []
            for ev in issue.get('evidence', [])[:3]:
                for seg in ev.get('request_response', {}).get('response_highlights', []):
                    evidence.append(seg.get('highlight_region', '')[:300])
            issues.append({
                'name':        issue.get('name', 'Unknown Issue'),
                'severity':    sev,
                'confidence':  issue.get('confidence', 'tentative'),
                'description': issue.get('issue_background', '')[:600],
                'remediation': issue.get('remediation_background', '')[:400],
                'url':         url,
                'type_index':  issue.get('type_index', 0),
                'evidence':    evidence,
                'serial_number': '',
            })
        return issues

    @staticmethod
    def _strip_html(text):
        """Remove HTML tags for plain-text output."""
        import re
        return re.sub(r'<[^>]+>', '', text or '').strip()

    def cancel_scan(self, scan_id):
        """Cancel a running scan in Burp Suite backend."""
        try:
            success = False
            if self.edition == 'pro':
                # Try DELETE method first
                success = self._delete(f'/scan/{scan_id}')
                
                # If DELETE didn't work (or to be safe), try PUT to change status
                # Some Burp versions prefer this
                try:
                    url = f"{self.base_url.rstrip('/')}/scan/{scan_id}"
                    r = self.session.put(url, json={"status": "cancelled"}, timeout=10)
                    if r.status_code in (200, 202, 204):
                        success = True
                except:
                    pass
            else:
                # Enterprise
                success = self._delete(f'/scan/{scan_id}')
            
            return success
        except Exception as e:
            if self.display:
                self.display.debug(f"Cancel scan failed: {e}")
            return False

    # ── Public high-level methods ─────────────────────────────────────────

    def scan_target(self, target, scan_num=1, total_scans=1):
        """Run a full scan lifecycle. Returns result dict or None."""
        self.display.target_header(target, scan_num, total_scans)
        scan_start = datetime.now()

        try:
            self.display.info(f"Launching [{self.scan_type}] scan via Burp {self.edition.title()} API...")
            scan_id = self.start_scan(target)
            self.last_scan_id = scan_id
            self.display.success(f"Scan started | Task ID: [bold]{scan_id}[/]")

            final_status, status_data = self.wait_for_scan(scan_id, target, scan_num, total_scans)
            scan_end = datetime.now()
            duration = (scan_end - scan_start).total_seconds()

            if final_status == 'succeeded':
                self.display.success(f"Scan finished in [bold]{duration:.0f}s[/]")
            else:
                self.display.warning(f"Scan ended with status: {final_status}")

            self.display.info("Fetching issues from Burp...")
            issues = self.get_scan_issues(scan_id)
            severity_counts = self._count_severities(issues)
            self.display.show_findings(target, issues, severity_counts, duration)

            return {
                'target':          target,
                'scan_id':         scan_id,
                'status':          final_status,
                'scan_type':       self.scan_type,
                'edition':         self.edition,
                'start_time':      scan_start.isoformat(),
                'end_time':        scan_end.isoformat(),
                'duration_seconds': duration,
                'issues':          issues,
                'severity_counts': severity_counts,
                'metrics':         status_data.get('scan_metrics', {}) if isinstance(status_data, dict) else {},
            }

        except ConnectionError as e:
            self.display.error(f"Connection error: {e}")
        except Exception as e:
            self.display.error(f"Scan error for {target}: {e}")
        return None

    def _count_severities(self, issues):
        counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for i in issues:
            sev = i.get('severity', 'info').lower()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    # ── Status / utility commands ─────────────────────────────────────────

    def show_status(self):
        """List scans from the API."""
        try:
            if self.edition == 'pro':
                self.display.info("Burp Suite Professional API does not support listing all scans.")
                self.display.info("Use [bold cyan]burpscan get-report <task_id>[/] to see results for a specific scan.")
                return

            scans = self._get('/scan').get('scans', [])

            if not scans:
                self.display.info("No scans found.")
                return

            table = Table(title=f"Burp {self.edition.title()} — Scans", show_header=True)
            table.add_column("Task ID", style="cyan", width=10)
            table.add_column("Target URL", style="white", width=55)
            table.add_column("Status", style="green", width=14)
            table.add_column("Issues", style="yellow", width=8)

            for s in scans[:25]:
                tid    = str(s.get('task_id') or s.get('id', 'N/A'))
                status = (s.get('status') or s.get('scan_status', 'unknown'))
                urls   = ', '.join(s.get('urls', ['?'])[:2])[:53]
                n_iss  = str(s.get('scan_metrics', {}).get('issue_events', '-'))
                col    = 'green' if status == 'succeeded' else 'yellow' if 'run' in status else 'red'
                table.add_row(tid, urls, f"[{col}]{status}[/]", n_iss)

            self.display.console.print(table)
        except Exception as e:
            self.display.error(f"Status fetch failed: {e}")

    def list_scan_configurations(self):
        """Print built-in Pro configs or Enterprise configs."""
        if self.edition == 'pro':
            self.display.console.print("\n[bold cyan]Built-in Burp Suite Pro named configs:[/]")
            for c in BURP_PRO_NAMED_CONFIGS:
                self.display.console.print(f"  [green]•[/] {c}")
            self.display.console.print("\n[dim]Use with: --config \"Crawl strategy - faster\"[/]\n")
        else:
            try:
                data = self._get('/scan-configurations')
                table = Table(title="Enterprise Scan Configurations")
                table.add_column("Name", style="cyan")
                table.add_column("ID", style="dim")
                for cfg in data.get('scan_configurations', []):
                    table.add_row(cfg.get('name', 'N/A'), str(cfg.get('id', '')))
                self.display.console.print(table)
            except Exception as e:
                self.display.error(f"Cannot fetch configurations: {e}")

    def fetch_and_display_report(self, scan_id):
        """Fetch and pretty-print issues for a given scan id."""
        try:
            self.display.info(f"Fetching issues for scan/task ID: {scan_id}")
            issues = self.get_scan_issues(scan_id)
            severity_counts = self._count_severities(issues)
            self.display.show_findings(f"Scan #{scan_id}", issues, severity_counts, 0)
        except Exception as e:
            self.display.error(f"Cannot fetch report: {e}")
