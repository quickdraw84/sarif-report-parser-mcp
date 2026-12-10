"""Main entry point for the SARIF Report Parser MCP Apify Actor."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from apify import Actor

from .sarif_engine import DEFAULT_SARIF_REPORT, parse_sarif_report
from .ssrf_fetch import RemoteFetchError, SSRFValidationError, fetch_remote_text

ACTOR_SLUG = 'sarif-report-parser-mcp'
PRIMARY_EVENT = 'report-parsed'
USER_AGENT = f'Apify-{ACTOR_SLUG}/0.1 (+https://apify.com/quickdraw/{ACTOR_SLUG})'


async def charge_primary_event(count: int) -> int:
    """Charge Pay-Per-Event units only in live mode when report parsing succeeds."""
    if count <= 0:
        return 0
    try:
        await Actor.charge(event_name=PRIMARY_EVENT, count=count)
        Actor.log.info(f"Charged PPE event '{PRIMARY_EVENT}' x{count}")
    except Exception as exc:  # noqa: BLE001 - safe fallback when PPE is not configured locally
        Actor.log.debug(f'Pay-Per-Event charge skipped locally: {exc}')
    return count


def _collect_inline_reports(raw_input: dict[str, Any]) -> list[tuple[str, str | dict[str, Any]]]:
    entries: list[tuple[str, str | dict[str, Any]]] = []
    single = raw_input.get('sarifJson')
    if isinstance(single, str) and single.strip():
        entries.append(('inline:sarifJson', single))
    elif isinstance(single, dict):
        entries.append(('inline:sarifJson', single))

    raw_list = raw_input.get('sarifReports')
    if isinstance(raw_list, list):
        for idx, item in enumerate(raw_list, start=1):
            if isinstance(item, str) and item.strip():
                entries.append((f'inline:sarifReports[{idx}]', item))
            elif isinstance(item, dict):
                entries.append((f'inline:sarifReports[{idx}]', item))
    return entries


def _collect_urls(raw_input: dict[str, Any]) -> list[str]:
    raw_urls = raw_input.get('reportUrls')
    if raw_urls is None:
        return []
    if not isinstance(raw_urls, list):
        raise ValueError("'reportUrls' must be an array of HTTP/HTTPS URL strings.")
    urls: list[str] = []
    for item in raw_urls:
        if not isinstance(item, str):
            raise ValueError('Each entry in reportUrls must be a string.')
        cleaned = item.strip()
        if cleaned:
            urls.append(cleaned)
    return urls


async def main() -> None:
    """Run the SARIF Report Parser MCP Apify Actor."""
    async with Actor:
        started_at = datetime.now(timezone.utc)
        raw_input = await Actor.get_input() or {}

        if not isinstance(raw_input, dict):
            await Actor.fail(status_message='Actor input must be a JSON object.')
            return

        dry_run = bool(raw_input.get('dryRun', True))
        min_severity = str(raw_input.get('minSeverity', 'note')).lower()
        deduplicate = bool(raw_input.get('deduplicate', True))
        include_suppressed = bool(raw_input.get('includeSuppressed', False))
        fail_on_severity = str(raw_input.get('failOnSeverity', 'error')).lower()
        try:
            max_errors = max(0, int(raw_input.get('maxErrors', 0)))
            urls = _collect_urls(raw_input)
        except (ValueError, TypeError) as exc:
            await Actor.fail(status_message=f'Invalid input: {exc}')
            return

        payloads: list[tuple[str, str | dict[str, Any]]] = _collect_inline_reports(raw_input)
        for u in urls:
            try:
                final_url, text = await fetch_remote_text(u, user_agent=USER_AGENT)
                payloads.append((final_url, text))
            except (SSRFValidationError, RemoteFetchError) as exc:
                await Actor.fail(status_message=f'Remote SARIF fetch failed ({u}): {exc}')
                return

        if not payloads:
            payloads.append(('sample:default', json.dumps(DEFAULT_SARIF_REPORT)))

        Actor.log.info(
            f'Starting {ACTOR_SLUG}: reports={len(payloads)} | minSeverity={min_severity} | '
            f'deduplicate={deduplicate} | failOnSeverity={fail_on_severity} | dryRun={dry_run}'
        )

        succeeded_count = 0
        failed_count = 0
        all_passed = True
        billed_count = 0

        for idx, (source, payload) in enumerate(payloads, start=1):
            try:
                parsed = parse_sarif_report(
                    payload,
                    source=source,
                    min_severity=min_severity,
                    deduplicate=deduplicate,
                    include_suppressed=include_suppressed,
                    fail_on_severity=fail_on_severity,
                    max_errors=max_errors,
                )
                record = {
                    'index': idx,
                    **parsed,
                    'status': 'dry_run_validated' if dry_run else 'succeeded',
                    'dryRun': dry_run,
                }
                succeeded_count += 1
                if not parsed['ciGate']['passed']:
                    all_passed = False
                await Actor.push_data(record)
                if not dry_run:
                    billed_count += await charge_primary_event(1)
            except ValueError as exc:
                failed_count += 1
                all_passed = False
                await Actor.push_data(
                    {
                        'index': idx,
                        'source': source,
                        'sarifVersion': None,
                        'ciGate': {
                            'passed': False,
                            'failOnSeverity': fail_on_severity,
                            'maxErrors': max_errors,
                            'violationCount': 0,
                        },
                        'summary': {},
                        'findings': [],
                        'validationWarnings': [],
                        'status': 'error',
                        'dryRun': dry_run,
                        'error': str(exc),
                    }
                )

        finished_at = datetime.now(timezone.utc)
        output_summary = {
            'actor': ACTOR_SLUG,
            'dryRun': dry_run,
            'billedEvent': PRIMARY_EVENT if billed_count > 0 else None,
            'billedCount': billed_count,
            'reportsProcessed': len(payloads),
            'succeededCount': succeeded_count,
            'failedCount': failed_count,
            'allGatesPassed': all_passed,
            'durationSeconds': round((finished_at - started_at).total_seconds(), 3),
            'finishedAt': finished_at.isoformat(),
        }
        await Actor.set_value('OUTPUT', output_summary)
        Actor.log.info(
            f'Completed {ACTOR_SLUG}: succeeded={succeeded_count} | failed={failed_count} | '
            f'allGatesPassed={all_passed} | billedCount={billed_count} | dryRun={dry_run}'
        )
