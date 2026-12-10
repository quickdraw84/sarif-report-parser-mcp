## What does SARIF Report Parser MCP do?

**SARIF Report Parser MCP** is a 100% local, zero-browser Python Apify Actor that ingests **SARIF 2.1.0** static-analysis reports (from CodeQL, Semgrep, Trivy, Snyk, Bandit, ESLint, etc.), normalizes findings with rule metadata and CWE tags, deduplicates overlapping alerts by fingerprint, and evaluates CI/CD pass/fail severity gates.

No API keys or external services are required — security reports remain inside the Apify container (with optional SSRF-guarded public HTTP/HTTPS URL fetching).

---

## Key Features

- **Multi-Run SARIF 2.1.0 Normalization:** Indexes `tool.driver.rules` and `tool.extensions[].rules`, extracts `security-severity`, CWE identifiers (`CWE-*`), normalized file paths, line/column spans, and code snippets.
- **Fingerprint Deduplication (`deduplicate: true`):** Merges identical findings across scanners (e.g., Semgrep + CodeQL) via SARIF `partialFingerprints`/`fingerprints` or canonical `(ruleId, filePath, startLine, message)` SHA-256 hashes.
- **Configurable CI/CD Pass/Fail Gate:** Filters by `minSeverity` (`note`/`warning`/`error`), ignores accepted suppressions by default, and computes `ciGate.passed` using `failOnSeverity` and `maxErrors`.

---

## Example Input (`dryRun: false`)

```json
{
    "sarifReports": ["{\"version\":\"2.1.0\",\"runs\":[...]}"],
    "minSeverity": "note",
    "deduplicate": true,
    "failOnSeverity": "error",
    "maxErrors": 0,
    "dryRun": false
}
```

---

## Example Output (Dataset Item)

```json
{
    "index": 1,
    "source": "inline:sarifReports[1]",
    "sarifVersion": "2.1.0",
    "ciGate": {
        "passed": false,
        "failOnSeverity": "error",
        "maxErrors": 0,
        "violationCount": 1
    },
    "summary": {
        "runCount": 2,
        "tools": ["CodeQL", "Semgrep"],
        "rawFindingsCount": 4,
        "uniqueFindingsCount": 3,
        "duplicatesRemoved": 1,
        "severityCounts": { "error": 1, "warning": 1, "note": 1 },
        "byCwe": { "CWE-89": 1, "CWE-377": 1 }
    },
    "status": "succeeded",
    "dryRun": false
}
```

---

## MCP Integration

Connect AppSec triage or CI/CD agents via the **Apify MCP Server** (`mcp.apify.com`) to `quickdraw/sarif-report-parser-mcp` to normalize multi-scanner SAST output into a clean, deduplicated JSON feed.

---

## Pay-Per-Event Pricing

| Event | Price | Notes |
| :--- | :--- | :--- |
| `report-parsed` | **$0.003 / report** | Charged once per successfully parsed SARIF report in live mode (`dryRun: false`). |
| `dryRun: true` | **Free** | Executes full local SARIF parsing, deduplication, and CI gating without PPE charges. |
