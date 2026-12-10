"""SARIF 2.1.0 static-analysis report parser, deduplicator, and CI/CD gate analyzer."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any

SEVERITY_RANK = {'note': 1, 'warning': 2, 'error': 3}
CWE_PATTERN = re.compile(r'(?:external/cwe/)?(cwe-0*(\d+))', re.IGNORECASE)

DEFAULT_SARIF_REPORT: dict[str, Any] = {
    '$schema': 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    'version': '2.1.0',
    'runs': [
        {
            'tool': {
                'driver': {
                    'name': 'Semgrep',
                    'semanticVersion': '1.95.0',
                    'rules': [
                        {
                            'id': 'python.lang.security.audit.formatted-sql-query',
                            'name': 'FormattedSqlQuery',
                            'shortDescription': {'text': 'Potential SQL injection via string formatting'},
                            'defaultConfiguration': {'level': 'error'},
                            'properties': {
                                'tags': ['security', 'CWE-89'],
                                'security-severity': '8.8',
                            },
                        },
                        {
                            'id': 'python.lang.best-practice.hardcoded-tmp-path',
                            'name': 'HardcodedTmpPath',
                            'shortDescription': {'text': 'Insecure temporary directory path'},
                            'defaultConfiguration': {'level': 'warning'},
                            'properties': {'tags': ['security', 'CWE-377']},
                        },
                    ],
                }
            },
            'results': [
                {
                    'ruleId': 'python.lang.security.audit.formatted-sql-query',
                    'level': 'error',
                    'message': {'text': 'Unsanitized user_id interpolated into SQL SELECT query.'},
                    'locations': [
                        {
                            'physicalLocation': {
                                'artifactLocation': {'uri': 'src/db/queries.py'},
                                'region': {
                                    'startLine': 42,
                                    'endLine': 42,
                                    'startColumn': 12,
                                    'endColumn': 58,
                                    'snippet': {
                                        'text': "cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')"
                                    },
                                },
                            }
                        }
                    ],
                    'partialFingerprints': {'primaryLocationLineHash': 'fp-sql-89-line42'},
                },
                {
                    'ruleId': 'python.lang.best-practice.hardcoded-tmp-path',
                    'level': 'warning',
                    'message': {'text': 'Use tempfile.mkstemp() instead of /tmp/export.csv.'},
                    'locations': [
                        {
                            'physicalLocation': {
                                'artifactLocation': {'uri': 'src/utils/export.py'},
                                'region': {'startLine': 17, 'startColumn': 5},
                            }
                        }
                    ],
                },
            ],
        },
        {
            'tool': {
                'driver': {
                    'name': 'CodeQL',
                    'semanticVersion': '2.19.1',
                    'rules': [
                        {
                            'id': 'py/sql-injection',
                            'name': 'SqlInjection',
                            'defaultConfiguration': {'level': 'error'},
                            'properties': {
                                'tags': ['security', 'external/cwe/cwe-089'],
                                'security-severity': '9.0',
                            },
                        },
                        {
                            'id': 'py/unused-import',
                            'name': 'UnusedImport',
                            'defaultConfiguration': {'level': 'note'},
                            'properties': {'tags': ['maintainability']},
                        },
                    ],
                }
            },
            'results': [
                {
                    'ruleId': 'py/sql-injection',
                    'level': 'error',
                    'message': {'text': 'SQL query built from user-controlled source.'},
                    'locations': [
                        {
                            'physicalLocation': {
                                'artifactLocation': {'uri': './src/db/queries.py'},
                                'region': {'startLine': 42, 'startColumn': 12},
                            }
                        }
                    ],
                    'partialFingerprints': {'primaryLocationLineHash': 'fp-sql-89-line42'},
                },
                {
                    'ruleId': 'py/unused-import',
                    'level': 'note',
                    'message': {'text': "Unused import 'os' in module."},
                    'locations': [
                        {
                            'physicalLocation': {
                                'artifactLocation': {'uri': 'src/utils/export.py'},
                                'region': {'startLine': 3, 'startColumn': 1},
                            }
                        }
                    ],
                },
            ],
        },
    ],
}


def _normalize_file_uri(uri: str | None) -> str:
    if not uri:
        return '<unknown>'
    cleaned = uri.strip().replace('\\', '/')
    if cleaned.startswith('file:///'):
        cleaned = cleaned[8:]
    elif cleaned.startswith('file://'):
        cleaned = cleaned[7:]
    while cleaned.startswith('./'):
        cleaned = cleaned[2:]
    return cleaned or '<unknown>'


def _normalize_severity(raw_level: str | None) -> str:
    lvl = (raw_level or 'warning').lower().strip()
    if lvl in ('error', 'warning', 'note'):
        return lvl
    if lvl == 'none':
        return 'note'
    return 'warning'


def _extract_cwes(tags: list[str]) -> list[str]:
    cwes: list[str] = []
    seen: set[str] = set()
    for tag in tags:
        m = CWE_PATTERN.search(str(tag))
        if m:
            norm = f'CWE-{int(m.group(2))}'
            if norm not in seen:
                seen.add(norm)
                cwes.append(norm)
    return cwes


def _index_rules(run: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    tool = run.get('tool') if isinstance(run.get('tool'), dict) else {}
    driver = tool.get('driver') if isinstance(tool.get('driver'), dict) else {}
    by_id: dict[str, dict[str, Any]] = {}
    driver_rules: list[dict[str, Any]] = []

    raw_driver_rules = driver.get('rules')
    if isinstance(raw_driver_rules, list):
        for r in raw_driver_rules:
            if isinstance(r, dict):
                driver_rules.append(r)
                rid = r.get('id')
                if isinstance(rid, str):
                    by_id[rid] = r

    for ext in tool.get('extensions') or []:
        if isinstance(ext, dict) and isinstance(ext.get('rules'), list):
            for r in ext['rules']:
                if isinstance(r, dict) and isinstance(r.get('id'), str):
                    by_id.setdefault(r['id'], r)

    return by_id, driver_rules


def _compute_fingerprint(
    result: dict[str, Any],
    rule_id: str,
    file_path: str,
    start_line: int | None,
    message: str,
) -> tuple[str, str]:
    for fp_field in ('partialFingerprints', 'fingerprints'):
        fp_map = result.get(fp_field)
        if isinstance(fp_map, dict) and fp_map:
            first_key = sorted(fp_map.keys())[0]
            first_val = str(fp_map[first_key])
            if first_val:
                return f'{first_key}:{first_val}', 'sarif_fingerprint'

    canonical = f'{rule_id}|{file_path}|{start_line or 0}|{message.strip()}'
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]
    return f'sha256:{digest}', 'canonical_hash'


def parse_sarif_report(
    raw_payload: str | dict[str, Any],
    *,
    source: str,
    min_severity: str = 'note',
    deduplicate: bool = True,
    include_suppressed: bool = False,
    fail_on_severity: str = 'error',
    max_errors: int = 0,
) -> dict[str, Any]:
    """Parse, normalize, deduplicate, and evaluate a single SARIF 2.1.0 report."""
    if isinstance(raw_payload, str):
        try:
            doc = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            raise ValueError(f'Invalid SARIF JSON in {source}: {exc}') from exc
    elif isinstance(raw_payload, dict):
        doc = raw_payload
    else:
        raise ValueError(f'SARIF payload in {source} must be a JSON string or object.')

    if not isinstance(doc, dict):
        raise ValueError(f'SARIF root document in {source} must be a JSON object.')

    warnings: list[str] = []
    version = str(doc.get('version') or '')
    if version != '2.1.0':
        warnings.append(f"Expected SARIF version '2.1.0', found '{version or 'missing'}'.")

    runs = doc.get('runs')
    if not isinstance(runs, list):
        raise ValueError(f"SARIF document in {source} is missing required 'runs' array.")

    min_rank = SEVERITY_RANK.get(min_severity, 1)
    raw_findings: list[dict[str, Any]] = []
    tools_seen: set[str] = set()
    suppressed_skipped = 0

    for run_idx, run in enumerate(runs, start=1):
        if not isinstance(run, dict):
            warnings.append(f'Run #{run_idx} is not an object and was skipped.')
            continue
        tool = run.get('tool') if isinstance(run.get('tool'), dict) else {}
        driver = tool.get('driver') if isinstance(tool.get('driver'), dict) else {}
        tool_name = str(driver.get('name') or f'Tool-{run_idx}')
        tool_version = driver.get('semanticVersion') or driver.get('version')
        tools_seen.add(tool_name)

        rules_by_id, driver_rules = _index_rules(run)
        results = run.get('results')
        if not isinstance(results, list):
            continue

        for res in results:
            if not isinstance(res, dict):
                continue

            suppressions = res.get('suppressions') or []
            is_suppressed = isinstance(suppressions, list) and any(
                isinstance(s, dict) and s.get('status', 'accepted') != 'rejected' for s in suppressions
            )
            if is_suppressed and not include_suppressed:
                suppressed_skipped += 1
                continue

            rule_id = res.get('ruleId')
            rule_obj: dict[str, Any] = {}
            if isinstance(rule_id, str) and rule_id in rules_by_id:
                rule_obj = rules_by_id[rule_id]
            elif isinstance(res.get('ruleIndex'), int) and 0 <= res['ruleIndex'] < len(driver_rules):
                rule_obj = driver_rules[res['ruleIndex']]
                rule_id = rule_id or rule_obj.get('id')
            rule_id_str = str(rule_id or 'UNKNOWN_RULE')

            rule_props = rule_obj.get('properties') if isinstance(rule_obj.get('properties'), dict) else {}
            res_props = res.get('properties') if isinstance(res.get('properties'), dict) else {}
            default_cfg = (
                rule_obj.get('defaultConfiguration')
                if isinstance(rule_obj.get('defaultConfiguration'), dict)
                else {}
            )
            severity = _normalize_severity(res.get('level') or default_cfg.get('level'))
            if SEVERITY_RANK[severity] < min_rank:
                continue

            tags_raw = list(rule_props.get('tags') or []) + list(res_props.get('tags') or [])
            tags = list(dict.fromkeys(str(t) for t in tags_raw))
            cwes = _extract_cwes(tags)
            sec_sev = res_props.get('security-severity') or rule_props.get('security-severity')

            msg_obj = res.get('message') if isinstance(res.get('message'), dict) else {}
            message = str(msg_obj.get('text') or msg_obj.get('markdown') or '').strip()

            locs = res.get('locations') if isinstance(res.get('locations'), list) else []
            phys = (
                locs[0].get('physicalLocation')
                if locs and isinstance(locs[0], dict) and isinstance(locs[0].get('physicalLocation'), dict)
                else {}
            )
            artifact = phys.get('artifactLocation') if isinstance(phys.get('artifactLocation'), dict) else {}
            region = phys.get('region') if isinstance(phys.get('region'), dict) else {}
            snippet_obj = region.get('snippet') if isinstance(region.get('snippet'), dict) else {}

            file_path = _normalize_file_uri(artifact.get('uri'))
            start_line = region.get('startLine')
            fingerprint, fp_source = _compute_fingerprint(res, rule_id_str, file_path, start_line, message)

            raw_findings.append(
                {
                    'toolName': tool_name,
                    'toolVersion': tool_version,
                    'detectedByTools': [tool_name],
                    'ruleId': rule_id_str,
                    'ruleName': rule_obj.get('name'),
                    'severity': severity,
                    'securitySeverity': str(sec_sev) if sec_sev is not None else None,
                    'cwes': cwes,
                    'tags': tags,
                    'message': message,
                    'filePath': file_path,
                    'startLine': start_line,
                    'endLine': region.get('endLine'),
                    'startColumn': region.get('startColumn'),
                    'endColumn': region.get('endColumn'),
                    'snippet': snippet_obj.get('text'),
                    'suppressed': is_suppressed,
                    'fingerprint': fingerprint,
                    'fingerprintSource': fp_source,
                    'duplicateCount': 1,
                }
            )

    if deduplicate:
        merged_by_fp: dict[str, dict[str, Any]] = {}
        for item in raw_findings:
            fp = item['fingerprint']
            if fp not in merged_by_fp:
                merged_by_fp[fp] = item
            else:
                existing = merged_by_fp[fp]
                existing['duplicateCount'] += 1
                if item['toolName'] not in existing['detectedByTools']:
                    existing['detectedByTools'].append(item['toolName'])
                if SEVERITY_RANK[item['severity']] > SEVERITY_RANK[existing['severity']]:
                    existing['severity'] = item['severity']
                for cwe in item['cwes']:
                    if cwe not in existing['cwes']:
                        existing['cwes'].append(cwe)
                for tag in item['tags']:
                    if tag not in existing['tags']:
                        existing['tags'].append(tag)
        final_findings = list(merged_by_fp.values())
    else:
        final_findings = raw_findings

    final_findings.sort(key=lambda f: (-SEVERITY_RANK[f['severity']], f['filePath'], f['startLine'] or 0))

    sev_counts = Counter(f['severity'] for f in final_findings)
    tool_counts = Counter(t for f in final_findings for t in f['detectedByTools'])
    cwe_counts = Counter(c for f in final_findings for c in f['cwes'])
    file_counts = Counter(f['filePath'] for f in final_findings)

    if fail_on_severity == 'never':
        gate_violations = 0
        passed = True
    else:
        gate_rank = SEVERITY_RANK.get(fail_on_severity, 3)
        gate_violations = sum(1 for f in final_findings if SEVERITY_RANK[f['severity']] >= gate_rank)
        passed = gate_violations <= max_errors

    return {
        'source': source,
        'sarifVersion': version or None,
        'ciGate': {
            'passed': passed,
            'failOnSeverity': fail_on_severity,
            'maxErrors': max_errors,
            'violationCount': gate_violations,
        },
        'summary': {
            'runCount': len(runs),
            'tools': sorted(tools_seen),
            'rawFindingsCount': len(raw_findings),
            'uniqueFindingsCount': len(final_findings),
            'duplicatesRemoved': len(raw_findings) - len(final_findings),
            'suppressedSkipped': suppressed_skipped,
            'severityCounts': {
                'error': sev_counts.get('error', 0),
                'warning': sev_counts.get('warning', 0),
                'note': sev_counts.get('note', 0),
            },
            'byTool': dict(tool_counts),
            'byCwe': dict(cwe_counts),
            'topFiles': [{'filePath': k, 'count': v} for k, v in file_counts.most_common(10)],
        },
        'findings': final_findings,
        'validationWarnings': warnings,
        'error': None,
    }
