import { app, WebContents } from 'electron';
import * as fs from 'fs';
import * as path from 'path';
import { COVERAGE_DISCLAIMER, SecurityScanReport } from './securityChecks';

export type LogSeverity = 'error' | 'warning' | 'info';

export interface ErrorLogEntry {
  id: string;
  timestamp: string;
  siteUrl: string;
  type: string;
  severity: LogSeverity;
  message: string;
  details?: string;
  stepNumber?: number;
}

interface PendingRequest {
  url: string;
  method: string;
  startTime: number;
}

export class ErrorLogger {
  private logs: ErrorLogEntry[] = [];
  private pendingRequests = new Map<string, PendingRequest>();
  private currentStep: number | undefined;
  private onNewEntry?: (entry: ErrorLogEntry) => void;
  private attachedWcs = new WeakSet<WebContents>();

  constructor(onNewEntry?: (entry: ErrorLogEntry) => void) {
    this.onNewEntry = onNewEntry;
    this.loadTodayLogs();
  }

  setCurrentStep(step?: number): void {
    this.currentStep = step;
  }

  private getLogFilePath(): string {
    const dateStr = new Date().toISOString().slice(0, 10);
    return path.join(app.getPath('userData'), 'logs', `${dateStr}.jsonl`);
  }

  private loadTodayLogs(): void {
    try {
      const filePath = this.getLogFilePath();
      if (!fs.existsSync(filePath)) return;
      const lines = fs.readFileSync(filePath, 'utf-8').split('\n').filter(Boolean);
      this.logs = lines.slice(-500).map((line) => JSON.parse(line) as ErrorLogEntry);
    } catch {
      this.logs = [];
    }
  }

  addEntry(entry: Omit<ErrorLogEntry, 'id' | 'timestamp' | 'stepNumber'>): ErrorLogEntry {
    const full: ErrorLogEntry = {
      ...entry,
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      stepNumber: this.currentStep,
    };
    this.logs.push(full);
    if (this.logs.length > 1000) {
      this.logs.shift();
    }

    try {
      const filePath = this.getLogFilePath();
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.appendFileSync(filePath, JSON.stringify(full) + '\n', 'utf-8');
    } catch {
      // Ignore disk write errors
    }

    this.onNewEntry?.(full);
    return full;
  }

  getLogs(): ErrorLogEntry[] {
    return this.logs;
  }

  getRecentForUrl(siteUrl: string, limit = 20): ErrorLogEntry[] {
    let host = '';
    try {
      host = new URL(siteUrl).hostname;
    } catch {
      host = siteUrl;
    }
    return this.logs
      .filter((l) => l.siteUrl.includes(host))
      .slice(-limit);
  }

  clearLogs(): void {
    this.logs = [];
    try {
      const filePath = this.getLogFilePath();
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } catch {
      // Ignore
    }
  }

  exportLogs(format: 'json' | 'markdown' | 'html' | 'sarif'): string {
    if (format === 'json') {
      return JSON.stringify(this.logs, null, 2);
    }
    if (format === 'sarif') {
      return JSON.stringify(
        {
          $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: { driver: { name: 'CursorPilot', informationUri: 'https://github.com/subarnomondal/CursorPilot', rules: [] } },
              results: this.logs.map((l) => ({
                ruleId: l.type,
                level: l.severity === 'error' ? 'error' : l.severity === 'warning' ? 'warning' : 'note',
                message: { text: l.details ? `${l.message}\n${l.details}` : l.message },
                locations: [{ physicalLocation: { artifactLocation: { uri: l.siteUrl } } }],
              })),
            },
          ],
        },
        null,
        2
      );
    }
    if (format === 'markdown') {
      const lines = ['# CursorPilot Error & Test Report', `Generated: ${new Date().toISOString()}`, ''];
      for (const l of this.logs) {
        lines.push(`- **[${l.severity.toUpperCase()}]** \`${l.type}\` (${l.siteUrl}) — ${l.message}`);
        if (l.details) lines.push(`  - Details: ${l.details.replace(/\n/g, ' ')}`);
      }
      return lines.join('\n');
    }
    const esc = (s: string) =>
      String(s || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    const rows = this.logs
      .map(
        (l) =>
          `<tr><td>${esc(l.timestamp)}</td><td>${esc(l.severity)}</td><td>${esc(l.type)}</td><td>${esc(l.siteUrl)}</td><td>${esc(l.message)}</td></tr>`
      )
      .join('\n');
    return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>CursorPilot Report</title><style>body{font-family:system-ui;padding:20px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:6px 10px;text-align:left;font-size:13px}</style></head><body><h1>CursorPilot Report</h1><table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Site</th><th>Message</th></tr></thead><tbody>${rows}</tbody></table></body></html>`;
  }

  exportScanReport(report: SecurityScanReport, format: 'json' | 'markdown' | 'html' | 'sarif'): string {
    if (format === 'json') return JSON.stringify(report, null, 2);
    if (format === 'sarif') {
      const rulesMap = new Map<string, { id: string; shortDescription: { text: string }; help: { text: string } }>();
      for (const f of report.findings) {
        if (!rulesMap.has(f.id)) {
          rulesMap.set(f.id, {
            id: f.id,
            shortDescription: { text: f.title },
            help: { text: `${f.whyItMatters}\n\nFix:\n${f.remediation}` },
          });
        }
      }
      return JSON.stringify(
        {
          $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'CursorPilot Security Audit',
                  informationUri: 'https://github.com/subarnomondal/CursorPilot',
                  rules: Array.from(rulesMap.values()),
                },
              },
              results: report.findings.map((f) => ({
                ruleId: f.id,
                level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' || f.severity === 'low' ? 'warning' : 'note',
                message: { text: `${f.title} — ${f.whyItMatters} (Evidence: ${f.evidence})` },
                locations: [{ physicalLocation: { artifactLocation: { uri: f.target } } }],
              })),
            },
          ],
        },
        null,
        2
      );
    }
    if (format === 'markdown') {
      const lines = [
        `# CursorPilot Security Audit — Grade ${report.grade} (${report.score}/100)`,
        `- **Target:** ${report.url}`,
        `- **Scanned:** ${report.scannedAt}`,
        `- **Pages Scanned (${report.pagesScanned.length}):** ${report.pagesScanned.join(', ')}`,
        '',
        '## Findings',
        ...(report.findings.length
          ? report.findings.flatMap((f) => [
              `### [${f.severity.toUpperCase()}] ${f.title} (\`${f.id}\`)`,
              `- **Category:** ${f.category}${f.owasp ? ` | **OWASP:** ${f.owasp}` : ''}`,
              `- **Target:** ${f.target}`,
              `- **Why it matters:** ${f.whyItMatters}`,
              `- **Evidence:** ${f.evidence}`,
              `- **How to fix:**\n\`\`\`text\n${f.remediation}\n\`\`\``,
              '',
            ])
          : ['No issues detected in passive checks.']),
        report.passedChecks.length ? `## Passed Checks\n${report.passedChecks.map((p) => `- ${p}`).join('\n')}` : '',
        '',
        `> ${COVERAGE_DISCLAIMER}`,
      ];
      return lines.join('\n');
    }
    const esc = (s: string) =>
      String(s || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    const cards = report.findings
      .map(
        (f) => `<section style="border:1px solid #333;border-radius:8px;padding:12px;margin:10px 0">
          <h3 style="margin:0 0 6px">[${esc(f.severity.toUpperCase())}] ${esc(f.title)}</h3>
          <p style="margin:4px 0"><strong>Target:</strong> ${esc(f.target)} | <strong>OWASP:</strong> ${esc(f.owasp || 'General')}</p>
          <p style="margin:4px 0"><strong>Why it matters:</strong> ${esc(f.whyItMatters)}</p>
          <p style="margin:4px 0"><strong>Evidence:</strong> <code>${esc(f.evidence)}</code></p>
          <pre style="background:#111;color:#eee;padding:8px;border-radius:6px;white-space:pre-wrap">${esc(f.remediation)}</pre>
        </section>`
      )
      .join('\n');
    return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>CursorPilot Security Report — Grade ${esc(report.grade)}</title><style>body{font-family:system-ui;max-width:900px;margin:24px auto;padding:0 16px;background:#0a0a0a;color:#f5f5f5}code{color:#7dd3fc}</style></head><body><h1>Security Audit: Grade ${esc(report.grade)} (${report.score}/100)</h1><p><strong>Target:</strong> ${esc(report.url)} | <strong>Pages:</strong> ${report.pagesScanned.length} | <strong>Scanned:</strong> ${esc(report.scannedAt)}</p>${cards || '<p>No issues detected.</p>'}<hr><p style="color:#a1a1aa;font-size:13px">${esc(COVERAGE_DISCLAIMER)}</p></body></html>`;
  }

  attach(wc: WebContents): void {
    if (this.attachedWcs.has(wc)) return;
    this.attachedWcs.add(wc);

    if (!wc.debugger.isAttached()) {
      wc.debugger.attach('1.3');
    }

    void wc.debugger.sendCommand('Runtime.enable').catch(() => {});
    void wc.debugger.sendCommand('Log.enable').catch(() => {});
    void wc.debugger.sendCommand('Network.enable').catch(() => {});
    void wc.debugger.sendCommand('Security.enable').catch(() => {});

    const reqKey = (requestId: string) => `${wc.id}:${requestId}`;

    wc.debugger.on('message', (_event, method, params) => {
      const siteUrl = wc.getURL() || 'about:blank';

      if (method === 'Runtime.consoleAPICalled') {
        const type = params.type as string;
        if (type === 'error' || type === 'warning') {
          const text = (params.args as Array<{ value?: unknown; description?: string }>)
            .map((a) => a.value ?? a.description ?? '')
            .join(' ');
          this.addEntry({
            siteUrl,
            type: `console.${type}`,
            severity: type === 'error' ? 'error' : 'warning',
            message: text || `Console ${type}`,
          });
        }
      } else if (method === 'Runtime.exceptionThrown') {
        const ex = params.exceptionDetails;
        const msg = ex?.exception?.description || ex?.text || 'Uncaught JS exception';
        const loc = ex?.url ? `${ex.url}:${ex.lineNumber}:${ex.columnNumber}` : '';
        this.addEntry({
          siteUrl,
          type: 'js.exception',
          severity: 'error',
          message: msg.split('\n')[0],
          details: [loc, msg].filter(Boolean).join('\n'),
        });
      } else if (method === 'Log.entryAdded') {
        const entry = params.entry;
        if (entry?.level === 'error' || entry?.level === 'warning') {
          this.addEntry({
            siteUrl,
            type: `log.${entry.source || 'browser'}`,
            severity: entry.level === 'error' ? 'error' : 'warning',
            message: entry.text || 'Browser log entry',
            details: entry.url ? `${entry.url}:${entry.lineNumber ?? 0}` : undefined,
          });
        }
      } else if (method === 'Network.requestWillBeSent') {
        this.pendingRequests.set(reqKey(params.requestId), {
          url: params.request?.url || '',
          method: params.request?.method || 'GET',
          startTime: Date.now(),
        });
      } else if (method === 'Network.responseReceived') {
        const req = this.pendingRequests.get(reqKey(params.requestId));
        const status = params.response?.status as number;
        const url = params.response?.url || req?.url || '';
        const duration = req ? Date.now() - req.startTime : 0;

        if (status >= 400) {
          this.addEntry({
            siteUrl,
            type: 'network.http_error',
            severity: status >= 500 ? 'error' : 'warning',
            message: `HTTP ${status} on ${req?.method || 'GET'} ${url}`,
            details: `Status: ${status}, Duration: ${duration}ms`,
          });
        } else if (duration > 3000) {
          this.addEntry({
            siteUrl,
            type: 'network.slow',
            severity: 'warning',
            message: `Slow request (${(duration / 1000).toFixed(1)}s): ${url}`,
          });
        }
      } else if (method === 'Network.loadingFinished') {
        const req = this.pendingRequests.get(reqKey(params.requestId));
        this.pendingRequests.delete(reqKey(params.requestId));
        const bytes = params.encodedDataLength as number;
        if (bytes > 2 * 1024 * 1024 && req) {
          this.addEntry({
            siteUrl,
            type: 'network.large_resource',
            severity: 'warning',
            message: `Large resource (${(bytes / (1024 * 1024)).toFixed(2)} MB): ${req.url}`,
          });
        }
      } else if (method === 'Network.loadingFailed') {
        const req = this.pendingRequests.get(reqKey(params.requestId));
        this.pendingRequests.delete(reqKey(params.requestId));
        if (!params.canceled) {
          this.addEntry({
            siteUrl,
            type: 'network.failed',
            severity: 'error',
            message: `Request failed (${params.errorText || 'error'}): ${req?.url || ''}`,
            details: `Method: ${req?.method || 'GET'}, BlockedReason: ${params.blockedReason || 'none'}`,
          });
        }
      } else if (method === 'Security.securityStateChanged') {
        if (params.securityState === 'insecure') {
          this.addEntry({
            siteUrl,
            type: 'security.insecure',
            severity: 'warning',
            message: `Insecure page / mixed content detected on ${siteUrl}`,
          });
        }
      }
    });

    wc.on('did-fail-load', (_e, errorCode, errorDescription, validatedURL) => {
      if (errorCode === -3) return; // Aborted
      this.addEntry({
        siteUrl: validatedURL || wc.getURL(),
        type: 'page.load_failed',
        severity: 'error',
        message: `Page failed to load (${errorCode}): ${errorDescription}`,
      });
    });

    wc.on('render-process-gone', (_e, details) => {
      this.addEntry({
        siteUrl: wc.getURL(),
        type: 'page.crashed',
        severity: 'error',
        message: `Renderer process crashed: ${details.reason}`,
      });
    });

    wc.on('unresponsive', () => {
      this.addEntry({
        siteUrl: wc.getURL(),
        type: 'page.unresponsive',
        severity: 'warning',
        message: 'Page became unresponsive',
      });
    });

    wc.on('certificate-error', (_e, url, error) => {
      this.addEntry({
        siteUrl: url,
        type: 'security.certificate',
        severity: 'error',
        message: `Certificate error: ${error}`,
      });
    });
  }
}
