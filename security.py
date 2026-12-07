#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
security.py – Security monitoring and threat intelligence with persistent suspicious status
"""
import ast
import os
import re
import json
import time
import logging
import ipaddress
from typing import Callable, Dict, List, Set

logger = logging.getLogger("wtfcalls.security")

SECURITY_LOG_FILE = "wtfcalls_security.log"

# Check for optional dependencies
try:
    import yaml
    yaml_available = True
except ImportError:
    yaml_available = False


class SecurityConfigError(Exception):
    """The security configuration file is missing or cannot be used"""


# --- custom rule conditions -------------------------------------------------
# Conditions from the config file are Python expressions over `conn`.
# They are validated against a whitelist before being compiled, so a config
# file cannot run arbitrary code.
_ALLOWED_NODES = (
    ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.USub,
    ast.BinOp, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod,
    ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
    ast.In, ast.NotIn, ast.Is, ast.IsNot,
    ast.IfExp, ast.Constant, ast.Name, ast.Load, ast.Attribute, ast.Call,
    ast.List, ast.Tuple, ast.Set,
)
_ALLOWED_METHODS = {'lower', 'upper', 'strip', 'startswith', 'endswith'}
_ALLOWED_FUNCTIONS = {'len': len, 'str': str, 'int': int, 'abs': abs, 'min': min, 'max': max}


def compile_condition(expression: str) -> Callable:
    """
    Turn a rule condition like "conn.rp > 50000" into a function of conn.
    Raises ValueError if the expression uses anything outside the whitelist.
    """
    if not isinstance(expression, str) or not expression.strip():
        raise ValueError("condition must be a non-empty string")
    try:
        tree = ast.parse(expression.strip(), mode='eval')
    except SyntaxError as exc:
        raise ValueError(f"syntax error: {exc.msg}") from None

    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_NODES):
            raise ValueError(f"{type(node).__name__} is not allowed in conditions")
        if isinstance(node, ast.Name) and node.id != 'conn' and node.id not in _ALLOWED_FUNCTIONS:
            raise ValueError(f"unknown name '{node.id}' (only 'conn' is available)")
        if isinstance(node, ast.Attribute) and node.attr.startswith('_'):
            raise ValueError(f"attribute '{node.attr}' is not allowed")
        if isinstance(node, ast.Call):
            func = node.func
            ok = ((isinstance(func, ast.Name) and func.id in _ALLOWED_FUNCTIONS) or
                  (isinstance(func, ast.Attribute) and func.attr in _ALLOWED_METHODS))
            if not ok or node.keywords:
                raise ValueError("only len/str/int/abs/min/max and the string methods "
                                 "lower/upper/strip/startswith/endswith may be called")

    code = compile(tree, '<rule condition>', 'eval')
    env = {'__builtins__': {}, **_ALLOWED_FUNCTIONS}
    return lambda conn: bool(eval(code, env, {'conn': conn}))


# A bare shell or Windows script host talking to the network is unusual.
# Script interpreters (python, node, ...) are deliberately not listed: they
# are ordinary network clients on most machines.
_SHELL_PATTERN = re.compile(
    r'^(sh|bash|dash|zsh|ksh|fish|cmd\.exe|powershell\.exe|wscript\.exe|cscript\.exe)$'
)


class ThreatIntelligence:
    """
    Basic threat intelligence engine for analyzing network connections
    """
    def __init__(self, config_path: str = None):
        self.known_malicious_ips = set()
        self.suspicious_ports = set()
        self.trusted_processes = set()
        self.trusted_connections = set()  # (process, remote_ip) pairs that are trusted
        self.rules = []
        
        # Load default rules
        self._load_default_rules()

        # Load custom rules if provided
        if config_path:
            self._load_custom_rules(config_path)

    def _load_default_rules(self) -> None:
        """Load default security rules"""
        # Suspicious ports (commonly used by malware)
        self.suspicious_ports = {
            # Common backdoor ports
            31337, 1337, 4444, 5555, 
            # Tor
            9050, 9051,
            # Common trojan ports
            6667, 6668, 6669,  # IRC often used for C&C
            8080, 8888, 8443,  # Alternate HTTP/HTTPS ports sometimes used for C&C
            # Uncommon but legitimate ports that might be suspicious in certain contexts
            6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889  # BitTorrent
        }
        
        # Default rule set
        self.rules = [
            {
                'name': 'Suspicious port',
                'description': 'Connection to potentially suspicious port',
                'condition': lambda conn: conn.rp in self.suspicious_ports,
                'threat_level': 1
            },
            {
                'name': 'Private to public',
                'description': 'Process with no internet need connecting to public IP',
                'condition': lambda conn: (self._is_private_ip(conn.lip) and 
                                          not self._is_private_ip(conn.rip) and
                                          conn.process_name in self.get_non_internet_processes()),
                'threat_level': 1
            },
            {
                'name': 'Unusual subprocess connections',
                'description': 'Shell or script host with a network connection',
                'condition': lambda conn: self._is_unusual_subprocess_connection(conn),
                'threat_level': 1
            },
            {
                'name': 'Non-browser on HTTP/HTTPS',
                'description': 'Non-browser process connecting to HTTP/HTTPS ports',
                'condition': lambda conn: (conn.rp in (80, 443, 8080, 8443) and 
                                          not self._is_browser_or_known_http_client(conn.process_name)),
                'threat_level': 1,
                # Flags most ordinary software; opt in with enable_rules in the config file
                'enabled': False,
                'exceptions': ['com.apple.WebKit', 'updates', 'slack', 'spotify', 'curl', 'wget']
            },
            {
                'name': 'High data volume',
                'description': 'Unusually high data volume for process type',
                'condition': lambda conn: (getattr(conn, 'bytes_sent', 0) or 0) > 10000000,
                'threat_level': 1
            },
            {
                'name': 'Known malicious IP',
                'description': 'Connection to known malicious IP address',
                'condition': lambda conn: conn.rip in self.known_malicious_ips,
                'threat_level': 2
            }
        ]
    
    def _load_custom_rules(self, config_path: str) -> None:
        """
        Load custom rules from a YAML or JSON configuration file.
        Raises SecurityConfigError if the file cannot be read or parsed;
        individual broken entries are skipped with a warning.
        """
        lower = config_path.lower()
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                if lower.endswith(('.yaml', '.yml')):
                    if not yaml_available:
                        raise SecurityConfigError("PyYAML is required for YAML configuration files")
                    config = yaml.safe_load(f)
                elif lower.endswith('.json'):
                    config = json.load(f)
                else:
                    raise SecurityConfigError(
                        f"Unsupported configuration format (use .yaml, .yml or .json): {config_path}")
        except SecurityConfigError:
            raise
        except OSError as exc:
            raise SecurityConfigError(f"Cannot read configuration file {config_path}: {exc.strerror or exc}") from None
        except Exception as exc:
            raise SecurityConfigError(f"Cannot parse configuration file {config_path}: {exc}") from None

        if config is None:
            return  # empty file
        if not isinstance(config, dict):
            raise SecurityConfigError(f"Configuration file {config_path} must contain a mapping at top level")

        for ip in config.get('malicious_ips') or []:
            try:
                self.known_malicious_ips.add(str(ipaddress.ip_address(str(ip).strip())))
            except ValueError:
                logger.warning("Ignoring invalid entry in malicious_ips: %r", ip)

        for port in config.get('suspicious_ports') or []:
            try:
                self.suspicious_ports.add(int(port))
            except (TypeError, ValueError):
                logger.warning("Ignoring invalid entry in suspicious_ports: %r", port)

        for name in config.get('trusted_processes') or []:
            self.trusted_processes.add(str(name))

        for tc in config.get('trusted_connections') or []:
            if isinstance(tc, dict) and 'process' in tc and 'ip' in tc:
                self.trusted_connections.add((str(tc['process']), str(tc['ip'])))
            else:
                logger.warning("Ignoring invalid entry in trusted_connections: %r", tc)

        # Switch built-in rules on or off by name
        by_name = {rule['name'].lower(): rule for rule in self.rules}
        for option, enabled in (('enable_rules', True), ('disable_rules', False)):
            for name in config.get(option) or []:
                rule = by_name.get(str(name).strip().lower())
                if rule is None:
                    logger.warning("Ignoring unknown rule in %s: %r", option, name)
                else:
                    rule['enabled'] = enabled

        for rule in config.get('custom_rules') or []:
            if not isinstance(rule, dict) or not all(k in rule for k in ('name', 'condition', 'threat_level')):
                logger.warning("Ignoring custom rule without name/condition/threat_level: %r", rule)
                continue
            try:
                exceptions = rule.get('exceptions') or []
                if isinstance(exceptions, str):
                    exceptions = [exceptions]
                self.rules.append({
                    'name': str(rule['name']),
                    'description': str(rule.get('description', '')),
                    'condition': compile_condition(rule['condition']),
                    'threat_level': int(rule['threat_level']),
                    'exceptions': [str(e) for e in exceptions],
                })
            except (TypeError, ValueError) as exc:
                logger.warning("Ignoring custom rule %r: %s", rule.get('name'), exc)

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP address is private, loopback or link-local"""
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    def _is_browser_or_known_http_client(self, process_name: str) -> bool:
        """Check if process is a known browser or HTTP client"""
        browsers = {'chrome', 'firefox', 'safari', 'opera', 'edge', 'brave', 'vivaldi', 
                    'wget', 'curl', 'httpie', 'requests', 'http', 'browser',
                    'google', 'claude', 'chatgpt', 'code'}
        
        process_lower = process_name.lower()
        
        # Check for common browser names
        for browser in browsers:
            if browser in process_lower:
                return True
        
        # macOS specific browser processes
        if any(x in process_name for x in ['com.apple.WebKit', 'com.apple.Safari']):
            return True
        
        # System update processes
        if 'update' in process_lower or 'apt' in process_lower or 'yum' in process_lower:
            return True
        
        return False
    
    def _is_unusual_subprocess_connection(self, conn) -> bool:
        """Check if a bare shell or script interpreter owns the connection"""
        name = os.path.basename(conn.process_name or '').lower()
        return bool(_SHELL_PATTERN.match(name))

    def get_non_internet_processes(self) -> Set[str]:
        """Get set of processes that typically don't need internet access"""
        # These are examples - should be customized based on environment
        return {
            'vim', 'vi', 'nano', 'emacs', 'gedit', 'textedit',
            'calc', 'calculator', 'terminal', 'konsole', 'iTerm',
            'sshd', 'systemd', 'init', 'cron', 'at', 'launchd'
        }
    
    def analyze_connection(self, conn) -> None:
        """
        Analyze a connection for suspicious activity
        Updates the connection's threat level and suspicious status
        """
        conn.suspicious = False
        conn.threat_level = 0
        conn.notes = ""
        context = getattr(conn, 'context', None)
        if isinstance(context, dict):
            context['rules'] = []   # (name, description, threat_level) of triggered rules

        # Skip trusted processes
        if conn.process_name in self.trusted_processes:
            conn.notes = "Trusted process"
            return
            
        # Skip trusted connections
        if (conn.process_name, conn.rip) in self.trusted_connections:
            conn.notes = "Trusted connection"
            return
        
        # Apply all rules
        triggered_rules = []
        max_threat_level = 0
        
        for rule in self.rules:
            if not rule.get('enabled', True):
                continue
            # Skip if there are exceptions and process is in them
            exceptions = rule.get('exceptions', [])
            if any(ex.lower() in conn.process_name.lower() for ex in exceptions):
                continue
                
            # Apply the rule condition
            try:
                if rule['condition'](conn):
                    triggered_rules.append(rule['name'])
                    if isinstance(context, dict):
                        context['rules'].append(
                            (rule['name'], rule.get('description', ''), rule['threat_level']))
                    max_threat_level = max(max_threat_level, rule['threat_level'])
            except Exception as e:
                logger.debug(f"Rule {rule['name']} evaluation error: {str(e)}")
        
        # Update connection with results
        conn.threat_level = max_threat_level
        conn.suspicious = max_threat_level > 0
        
        if triggered_rules:
            conn.notes = "Triggered rules: " + ", ".join(triggered_rules)

    def batch_analyze(self, connections: Dict) -> Dict[str, List]:
        """
        Analyze multiple connections and return results categorized by threat level
        """
        results = {
            'safe': [],
            'suspicious': [],
            'malicious': []
        }
        
        for conn in connections.values():
            self.analyze_connection(conn)
            
            if conn.threat_level == 0:
                results['safe'].append(conn)
            elif conn.threat_level == 1:
                results['suspicious'].append(conn)
            else:
                results['malicious'].append(conn)
        
        return results


class SecurityMonitor:
    """
    Monitors connections for security issues and keeps the alert history.

    One alert is raised when a connection is first flagged. While the
    connection stays flagged the alert is kept up to date (last seen, traffic,
    escalation); when the connection closes or is no longer flagged the alert
    is marked as ended and stays in the history.
    """
    MAX_ALERT_HISTORY = 10000

    def __init__(self, config_path: str = None, quiet: bool = False, process_inspector=None):
        self.threat_intel = ThreatIntelligence(config_path)
        self.alert_history = []
        self._open_alerts = {}  # connection key -> alert of a currently flagged connection
        self._next_id = 1
        self.quiet = quiet  # Control console logging
        if process_inspector is None:
            from process_control import describe_process
            process_inspector = describe_process
        self.process_inspector = process_inspector

        self._setup_logging()

    def _setup_logging(self):
        """Set up logging of security alerts (idempotent)"""
        logger.setLevel(logging.INFO)

        if not any(getattr(h, '_wtfcalls_file', False) for h in logger.handlers):
            try:
                # delay=True: the file is only created when the first alert is written
                file_handler = logging.FileHandler(SECURITY_LOG_FILE, mode="a", delay=True)
                file_handler._wtfcalls_file = True
                file_handler.setFormatter(logging.Formatter(
                    '%(asctime)s [%(levelname)s] %(message)s',
                    datefmt='%Y-%m-%d %H:%M:%S'))
                logger.addHandler(file_handler)
                # Alerts have their own file; keep them out of the general log
                logger.propagate = False
            except OSError:
                pass  # working directory not writable: alerts stay in memory only

        has_console = any(getattr(h, '_wtfcalls_console', False) for h in logger.handlers)
        if not self.quiet and not has_console:
            console_handler = logging.StreamHandler()
            console_handler._wtfcalls_console = True
            console_handler.setFormatter(logging.Formatter('[%(levelname)s] %(message)s'))
            logger.addHandler(console_handler)

    @staticmethod
    def _rules_of(conn) -> List[dict]:
        rules = (getattr(conn, 'context', None) or {}).get('rules') or []
        return [{'name': name, 'description': description, 'threat_level': level}
                for name, description, level in rules]

    def _new_alert(self, conn, now: float) -> dict:
        key = getattr(conn, 'key', None)
        rules = self._rules_of(conn)
        rule_names = ", ".join(rule['name'] for rule in rules) or conn.notes
        alert = {
            'id': self._next_id,
            'timestamp': now,
            'level': 'warning' if conn.threat_level == 1 else 'critical',
            'message': (f"Suspicious connection: {conn.process_name}[{conn.pid}] -> "
                        f"{conn.rip}:{conn.rp} ({rule_names})"),
            'details': {
                'process': conn.process_name,
                'pid': conn.pid,
                'protocol': getattr(conn, 'proto', 'tcp'),
                'direction': conn.direction,
                'remote_ip': conn.rip,
                'remote_port': conn.rp,
                'local_ip': conn.lip,
                'local_port': conn.lp,
                'threat_level': conn.threat_level,
                'rules': rules,
                'notes': conn.notes,
                'connection_key': list(key) if key is not None else None,
                # Who is behind it, captured while the process still exists
                'process_info': self.process_inspector(conn.pid),
                'state': 'active',          # active | closed | cleared
                'first_seen': getattr(conn, 'first_seen', now),
                'last_seen': now,
                'ended': None,
                'bytes_sent': 0,
                'bytes_received': 0,
                'traffic_measured': False,
            }
        }
        self._next_id += 1
        self._refresh_alert(alert, conn, now)
        return alert

    def _refresh_alert(self, alert: dict, conn, now: float) -> None:
        """Keep an open alert current with its still-flagged connection"""
        details = alert['details']
        details['last_seen'] = now
        details['bytes_sent'] = getattr(conn, 'bytes_sent', 0)
        details['bytes_received'] = getattr(conn, 'bytes_received', 0)
        details['traffic_measured'] = bool(getattr(conn, 'traffic_measured', False))
        if conn.threat_level > details['threat_level']:
            # Escalation (e.g. data volume rule, or a malicious IP added later)
            details['threat_level'] = conn.threat_level
            alert['level'] = 'warning' if conn.threat_level == 1 else 'critical'
        known = {rule['name'] for rule in details['rules']}
        for rule in self._rules_of(conn):
            if rule['name'] not in known:
                details['rules'].append(rule)
        details['notes'] = "Triggered rules: " + ", ".join(r['name'] for r in details['rules']) \
            if details['rules'] else conn.notes

    def check_connections(self, connections: Dict) -> List[dict]:
        """
        Analyze all connections (sets suspicious/threat_level/notes on each)
        and return the alerts that are new since the last call.
        """
        now = time.time()

        results = self.threat_intel.batch_analyze(connections)

        alerts = []
        flagged = set()
        for conn in results.get('suspicious', []) + results.get('malicious', []):
            key = getattr(conn, 'key', None)
            flagged.add(key)
            alert = self._open_alerts.get(key) if key is not None else None
            if alert is not None:
                self._refresh_alert(alert, conn, now)
                continue
            alert = self._new_alert(conn, now)
            if key is not None:
                self._open_alerts[key] = alert
            self.alert_history.append(alert)
            alerts.append(alert)

        # Alerts whose connection is gone or no longer flagged have ended
        for key in [k for k in self._open_alerts if k not in flagged]:
            details = self._open_alerts.pop(key)['details']
            details['state'] = 'cleared' if key in connections else 'closed'
            details['ended'] = now

        # Bound memory use on long runs
        if len(self.alert_history) > self.MAX_ALERT_HISTORY:
            del self.alert_history[:-self.MAX_ALERT_HISTORY]

        self.log_alerts(alerts)
        return alerts

    def _is_already_alerted(self, conn, now: float = None) -> bool:
        """Check if this connection currently has an open alert"""
        return getattr(conn, 'key', None) in self._open_alerts

    def log_alerts(self, alerts: List[dict]) -> None:
        """Log security alerts"""
        for alert in alerts:
            level = alert['level']
            
            if level == 'critical':
                logger.critical(alert['message'])
            elif level == 'warning':
                logger.warning(alert['message'])
            else:
                logger.info(alert['message'])
                
    def get_recent_alerts(self, seconds: int = 300) -> List[dict]:
        """Get alerts from the last X seconds"""
        now = time.time()
        return [a for a in self.alert_history if now - a['timestamp'] <= seconds]
        
    def get_alerts_by_process(self, process_name: str) -> List[dict]:
        """Get alerts for a specific process"""
        return [a for a in self.alert_history 
                if a['details']['process'].lower() == process_name.lower()]
                
    def export_alerts(self, filename: str, format: str = 'json') -> int:
        """Export alerts to file; returns the number of alerts written"""
        from utils import export_alerts
        return export_alerts(self.alert_history, filename, format)
