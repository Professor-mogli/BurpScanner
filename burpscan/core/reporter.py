"""
BurpScan - Report Generator
Generates HTML, JSON, and TXT vulnerability reports
"""

import json
import os
from datetime import datetime


class ReportGenerator:
    
    SEVERITY_BADGE = {
        'critical': ('#8B0000', '#FF4444', '🔴'),
        'high':     ('#7B2D00', '#FF6B35', '🟠'),
        'medium':   ('#7B6800', '#FFD700', '🟡'),
        'low':      ('#004080', '#4DA6FF', '🔵'),
        'info':     ('#2D2D2D', '#AAAAAA', '⚪'),
    }
    
    def __init__(self, output_dir='./reports'):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    def _filename(self, ext):
        return os.path.join(self.output_dir, f"burpscan_report_{self.timestamp}.{ext}")

    def generate_json(self, results, targets):
        """Generate JSON report"""
        report = {
            'burpscan_report': True,
            'generated_at': datetime.now().isoformat(),
            'tool': 'BurpScan v1.0.0',
            'targets': targets,
            'total_targets': len(targets),
            'summary': self._build_summary(results),
            'scans': results
        }
        path = self._filename('json')
        with open(path, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        return path

    def generate_txt(self, results, targets):
        """Generate plain text report"""
        lines = []
        lines.append("=" * 70)
        lines.append("  BURPSCAN VULNERABILITY REPORT")
        lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 70)
        lines.append("")
        
        summary = self._build_summary(results)
        lines.append(f"TARGETS SCANNED: {len(targets)}")
        lines.append(f"TOTAL ISSUES:    {summary['total_issues']}")
        lines.append(f"  Critical: {summary['critical']}")
        lines.append(f"  High:     {summary['high']}")
        lines.append(f"  Medium:   {summary['medium']}")
        lines.append(f"  Low:      {summary['low']}")
        lines.append(f"  Info:     {summary['info']}")
        lines.append("")
        
        for result in results:
            lines.append("=" * 70)
            lines.append(f"TARGET: {result['target']}")
            lines.append(f"Status: {result['status']} | Scan Type: {result['scan_type']}")
            lines.append(f"Duration: {result['duration_seconds']:.0f}s")
            lines.append(f"Issues: {len(result.get('issues', []))}")
            lines.append("")
            
            # Group by severity
            for sev in ['critical', 'high', 'medium', 'low', 'info']:
                issues = [i for i in result.get('issues', []) if i.get('severity', '').lower() == sev]
                if issues:
                    lines.append(f"  [{sev.upper()}] ({len(issues)} issues)")
                    for issue in issues:
                        lines.append(f"    ├─ {issue['name']}")
                        lines.append(f"    │  URL: {issue.get('url', 'N/A')}")
                        lines.append(f"    │  Confidence: {issue.get('confidence', 'N/A')}")
                        if issue.get('description'):
                            desc = issue['description'][:200].replace('\n', ' ')
                            lines.append(f"    │  Detail: {desc}...")
                        if issue.get('remediation'):
                            rem = issue['remediation'][:200].replace('\n', ' ')
                            lines.append(f"    │  Fix: {rem}...")
                        lines.append("")
            lines.append("")
        
        path = self._filename('txt')
        with open(path, 'w') as f:
            f.write('\n'.join(lines))
        return path

    def generate_html(self, results, targets):
        """Generate professional HTML report"""
        summary = self._build_summary(results)
        
        # Build target cards
        target_cards = ''
        for result in results:
            issues = result.get('issues', [])
            sc = result.get('severity_counts', {})
            
            issues_html = ''
            for sev in ['critical', 'high', 'medium', 'low', 'info']:
                sev_issues = [i for i in issues if i.get('severity', '').lower() == sev]
                if not sev_issues:
                    continue
                
                bg, color, emoji = self.SEVERITY_BADGE.get(sev, ('#333', '#fff', '⚪'))
                
                issue_items = ''
                for issue in sev_issues:
                    evidence_html = ''
                    for ev in issue.get('evidence', [])[:2]:
                        if ev:
                            evidence_html += f'<code class="evidence">{self._escape(str(ev)[:200])}</code>'
                    
                    issue_items += f'''
                    <div class="issue-item">
                        <div class="issue-header">
                            <span class="issue-name">{self._escape(issue['name'])}</span>
                            <span class="badge sev-{sev}">{sev.upper()}</span>
                        </div>
                        <div class="issue-meta">
                            <span>🔗 {self._escape(issue.get('url', 'N/A')[:100])}</span>
                            <span>📊 Confidence: {issue.get('confidence', 'N/A').title()}</span>
                        </div>
                        {"<div class='issue-desc'>" + self._escape(issue.get('description', '')[:400]) + "...</div>" if issue.get('description') else ""}
                        {"<div class='issue-rem'><strong>🔧 Remediation:</strong> " + self._escape(issue.get('remediation', '')[:300]) + "...</div>" if issue.get('remediation') else ""}
                        {evidence_html}
                    </div>'''
                
                issues_html += f'''
                <div class="sev-section">
                    <div class="sev-header sev-{sev}">
                        {emoji} {sev.upper()} — {len(sev_issues)} issue{'s' if len(sev_issues) > 1 else ''}
                    </div>
                    {issue_items}
                </div>'''
            
            status_class = 'success' if result['status'] == 'succeeded' else 'error'
            target_cards += f'''
            <div class="target-card">
                <div class="target-header">
                    <div>
                        <span class="target-url">🎯 {self._escape(result['target'])}</span>
                        <span class="scan-meta">
                            Scan ID: {result.get('scan_id','N/A')} | 
                            Type: {result['scan_type'].upper()} | 
                            Duration: {result['duration_seconds']:.0f}s
                        </span>
                    </div>
                    <span class="status-badge {status_class}">{result['status'].upper()}</span>
                </div>
                <div class="severity-bar">
                    {"".join(f'<span class="sev-pill sev-{s}">{s[:4].upper()}: {sc.get(s,0)}</span>' for s in ["critical","high","medium","low","info"])}
                </div>
                {issues_html if issues_html else '<div class="no-issues">✅ No vulnerabilities found for this target</div>'}
            </div>'''
        
        html = f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BurpScan Report — {datetime.now().strftime('%Y-%m-%d')}</title>
<style>
:root {{
  --bg: #0d1117; --surface: #161b22; --surface2: #21262d;
  --border: #30363d; --text: #c9d1d9; --text2: #8b949e;
  --accent: #58a6ff; --success: #3fb950; --error: #f85149;
  --warning: #d29922; --critical: #ff4444; --high: #ff6b35;
  --medium: #ffd700; --low: #4da6ff; --info: #888;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; padding: 24px; }}
.header {{ background: linear-gradient(135deg, #0d1117, #161b22); border: 1px solid var(--border); border-radius: 12px; padding: 32px; margin-bottom: 24px; text-align: center; }}
.header h1 {{ font-size: 2.2rem; color: var(--accent); letter-spacing: 2px; }}
.header .subtitle {{ color: var(--text2); margin-top: 8px; }}
.meta-row {{ display: flex; gap: 16px; justify-content: center; margin-top: 16px; flex-wrap: wrap; }}
.meta-pill {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 20px; padding: 4px 14px; font-size: 0.85rem; color: var(--text2); }}

.summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px; margin-bottom: 24px; }}
.summary-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; text-align: center; }}
.summary-card .count {{ font-size: 2.5rem; font-weight: 700; }}
.summary-card .label {{ font-size: 0.78rem; color: var(--text2); text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }}
.c-critical {{ color: var(--critical); border-color: var(--critical)44; }}
.c-high {{ color: var(--high); border-color: var(--high)44; }}
.c-medium {{ color: var(--medium); border-color: var(--medium)44; }}
.c-low {{ color: var(--low); border-color: var(--low)44; }}
.c-info {{ color: var(--info); }}
.c-total {{ color: var(--accent); }}

.target-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 20px; overflow: hidden; }}
.target-header {{ display: flex; justify-content: space-between; align-items: flex-start; padding: 16px 20px; background: var(--surface2); border-bottom: 1px solid var(--border); gap: 12px; flex-wrap: wrap; }}
.target-url {{ font-size: 1.05rem; font-weight: 600; color: var(--accent); display: block; }}
.scan-meta {{ font-size: 0.78rem; color: var(--text2); margin-top: 4px; display: block; }}
.status-badge {{ padding: 4px 12px; border-radius: 20px; font-size: 0.75rem; font-weight: 700; white-space: nowrap; }}
.status-badge.success {{ background: #3fb95022; color: var(--success); border: 1px solid var(--success); }}
.status-badge.error {{ background: #f8514922; color: var(--error); border: 1px solid var(--error); }}

.severity-bar {{ padding: 10px 20px; display: flex; gap: 8px; flex-wrap: wrap; border-bottom: 1px solid var(--border); background: #0d111733; }}
.sev-pill {{ padding: 2px 10px; border-radius: 10px; font-size: 0.75rem; font-weight: 600; }}
.sev-pill.sev-critical {{ background: #ff444422; color: var(--critical); border: 1px solid #ff444444; }}
.sev-pill.sev-high {{ background: #ff6b3522; color: var(--high); border: 1px solid #ff6b3544; }}
.sev-pill.sev-medium {{ background: #ffd70022; color: var(--medium); border: 1px solid #ffd70044; }}
.sev-pill.sev-low {{ background: #4da6ff22; color: var(--low); border: 1px solid #4da6ff44; }}
.sev-pill.sev-info {{ background: #88888822; color: var(--info); border: 1px solid #88888844; }}

.sev-section {{ margin: 0; }}
.sev-header {{ padding: 10px 20px; font-weight: 700; font-size: 0.85rem; letter-spacing: 1px; }}
.sev-header.sev-critical {{ background: #ff444411; color: var(--critical); border-left: 3px solid var(--critical); }}
.sev-header.sev-high {{ background: #ff6b3511; color: var(--high); border-left: 3px solid var(--high); }}
.sev-header.sev-medium {{ background: #ffd70011; color: var(--medium); border-left: 3px solid var(--medium); }}
.sev-header.sev-low {{ background: #4da6ff11; color: var(--low); border-left: 3px solid var(--low); }}
.sev-header.sev-info {{ background: #88888811; color: var(--info); border-left: 3px solid var(--info); }}

.issue-item {{ padding: 12px 20px 12px 28px; border-bottom: 1px solid var(--border); }}
.issue-item:last-child {{ border-bottom: none; }}
.issue-header {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; flex-wrap: wrap; }}
.issue-name {{ font-weight: 600; color: var(--text); }}
.badge {{ padding: 2px 8px; border-radius: 4px; font-size: 0.7rem; font-weight: 700; }}
.badge.sev-critical {{ background: var(--critical); color: #fff; }}
.badge.sev-high {{ background: var(--high); color: #fff; }}
.badge.sev-medium {{ background: var(--medium); color: #000; }}
.badge.sev-low {{ background: var(--low); color: #fff; }}
.badge.sev-info {{ background: var(--info); color: #fff; }}
.issue-meta {{ font-size: 0.78rem; color: var(--text2); margin-bottom: 8px; display: flex; gap: 16px; flex-wrap: wrap; }}
.issue-desc {{ font-size: 0.82rem; color: var(--text2); line-height: 1.5; margin-bottom: 6px; }}
.issue-rem {{ font-size: 0.82rem; color: #5da99f; line-height: 1.5; margin-bottom: 6px; }}
.evidence {{ display: block; background: #0d1117; border: 1px solid var(--border); border-radius: 4px; padding: 6px 10px; font-size: 0.75rem; margin-top: 6px; color: #f0883e; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }}
.no-issues {{ padding: 20px; text-align: center; color: var(--success); }}
.footer {{ text-align: center; color: var(--text2); font-size: 0.78rem; margin-top: 32px; padding: 16px; border-top: 1px solid var(--border); }}
</style>
</head>
<body>
<div class="header">
  <h1>🔍 BURPSCAN REPORT</h1>
  <div class="subtitle">Powered by Burp Suite Enterprise API</div>
  <div class="meta-row">
    <span class="meta-pill">📅 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span>
    <span class="meta-pill">🎯 {len(targets)} Target{'s' if len(targets) > 1 else ''} Scanned</span>
    <span class="meta-pill">🔎 {summary['total_issues']} Total Issues</span>
  </div>
</div>

<div class="summary-grid">
  <div class="summary-card c-total"><div class="count">{summary['total_issues']}</div><div class="label">Total Issues</div></div>
  <div class="summary-card c-critical"><div class="count">{summary['critical']}</div><div class="label">Critical</div></div>
  <div class="summary-card c-high"><div class="count">{summary['high']}</div><div class="label">High</div></div>
  <div class="summary-card c-medium"><div class="count">{summary['medium']}</div><div class="label">Medium</div></div>
  <div class="summary-card c-low"><div class="count">{summary['low']}</div><div class="label">Low</div></div>
  <div class="summary-card c-info"><div class="count">{summary['info']}</div><div class="label">Info</div></div>
</div>

{target_cards}

<div class="footer">
  Generated by BurpScan v1.0.0 | Burp Suite Enterprise API Client<br>
  Report for: {', '.join(targets[:5])}{'...' if len(targets) > 5 else ''}
</div>
</body>
</html>'''
        
        path = self._filename('html')
        with open(path, 'w') as f:
            f.write(html)
        return path

    def _build_summary(self, results):
        summary = {'total_issues': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for result in results:
            for issue in result.get('issues', []):
                sev = issue.get('severity', 'info').lower()
                summary['total_issues'] += 1
                summary[sev] = summary.get(sev, 0) + 1
        return summary

    def _escape(self, text):
        """HTML escape"""
        return str(text).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')
