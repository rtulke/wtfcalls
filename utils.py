#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
utils.py – Export functions for WTFCalls
"""
import csv
import json
import time
from typing import Dict, List

# Check for optional dependencies
try:
    import yaml
    yaml_available = True
except ImportError:
    yaml_available = False

CSV_FIELDS = ['pid', 'process_name', 'protocol', 'local_ip', 'local_port',
              'remote_ip', 'remote_port', 'direction', 'first_seen', 'last_seen',
              'duration', 'bytes_sent', 'bytes_received', 'traffic_measured',
              'suspicious', 'threat_level', 'notes']


class ExportError(Exception):
    """An export could not be written"""


def _connection_to_dict(conn) -> dict:
    if hasattr(conn, 'to_dict'):
        return conn.to_dict()
    return {
        'pid': conn.pid,
        'process_name': conn.process_name,
        'local_ip': conn.lip,
        'local_port': conn.lp,
        'remote_ip': conn.rip,
        'remote_port': conn.rp,
        'first_seen': conn.timestamp,
    }


def _require_yaml() -> None:
    if not yaml_available:
        raise ExportError("PyYAML is required for YAML export (pip install pyyaml)")


def export_connections(connections: Dict, filename: str, format: str = 'csv') -> int:
    """
    Export connections to a file (also when there are none, so the caller
    always gets a valid file). Returns the number of connections written.
    Raises ExportError on failure.
    """
    fmt = (format or '').lower()
    data = [_connection_to_dict(conn) for conn in connections.values()]

    try:
        if fmt == 'csv':
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction='ignore', restval='')
                writer.writeheader()
                writer.writerows(data)
        elif fmt == 'json':
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
        elif fmt == 'yaml':
            _require_yaml()
            with open(filename, 'w', encoding='utf-8') as f:
                yaml.safe_dump(data, f, sort_keys=False)
        else:
            raise ExportError(f"Unsupported export format: {format}")
    except OSError as exc:
        raise ExportError(f"Cannot write {filename}: {exc.strerror or exc}") from None

    return len(data)


def _format_time(timestamp: float) -> str:
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(timestamp))


def alert_format_for(filename: str) -> str:
    """Alert export format derived from the file extension (default: json)"""
    return 'yaml' if filename.lower().endswith(('.yaml', '.yml')) else 'json'


def export_alerts(alerts: List[dict], filename: str, format: str = 'json') -> int:
    """
    Export security alerts to a JSON or YAML file. Returns the number of
    alerts written. Raises ExportError on failure.
    """
    fmt = (format or '').lower()

    formatted = []
    for alert in alerts:
        item = dict(alert)
        item['timestamp'] = _format_time(alert['timestamp'])
        details = dict(item.get('details') or {})
        if details.get('connection_key') is not None:
            details['connection_key'] = list(details['connection_key'])
        for field in ('first_seen', 'last_seen', 'ended'):
            if details.get(field) is not None:
                details[field] = _format_time(details[field])
        if isinstance(details.get('process_info'), dict):
            info = dict(details['process_info'])
            if info.get('started') is not None:
                info['started'] = _format_time(info['started'])
            details['process_info'] = info
        if details.get('rules') is not None:
            details['rules'] = [dict(rule) for rule in details['rules']]
        item['details'] = details
        formatted.append(item)

    try:
        if fmt == 'json':
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(formatted, f, indent=2)
        elif fmt == 'yaml':
            _require_yaml()
            with open(filename, 'w', encoding='utf-8') as f:
                yaml.safe_dump(formatted, f, sort_keys=False)
        else:
            raise ExportError(f"Unsupported export format: {format}")
    except OSError as exc:
        raise ExportError(f"Cannot write {filename}: {exc.strerror or exc}") from None

    return len(formatted)
