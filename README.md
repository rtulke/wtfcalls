# WTF Calls

<b>W</b>hat <b>T</b>he <b>F</b>uck Calls is a tool for live security and monitoring of network connections and processes.

![Demo](/demo/wtfcalls.gif)


## Features

- **Live Connection Monitoring**: Detect, filter and display all network connections in real-time
- **TUI Interface**: Textual user interface with search, sorting, a detail view per connection and freeze
- **Security Analysis**: Detect potentially suspicious connections based on configurable rules, and see which rule fired
- **Traffic Monitoring**: Real per-connection byte counters, as totals or bytes per second
- **Process Control**: Terminate the process behind a connection (with confirmation)
- **Export Capabilities**: Export connection data and security alerts in CSV, JSON, or YAML format
- **Compatibility**: Linux (tested) and macOS (traffic counters and the non-root fallback are untested there)

## Installation

### Install as a command (recommended)

```bash
git clone https://github.com/rtulke/wtfcalls.git
cd wtfcalls
pipx install .        # or: pip install . inside a virtual environment
wtfcalls
```

Use `pipx` or a virtual environment rather than a system-wide `pip install`: the modules are
installed as top-level modules (`utils`, `filters`, ...) and could clash with other packages.

The sections below run `wtfcalls.py` straight from the checkout instead.


### Basic Installation (OS wide, Not recommended)

Required Python packages:
```bash
su - root
pip install --upgrade pip
pip install psutil rich textual pyyaml
git clone https://github.com/rtulke/wtfcalls.git
cd wtfcalls
chmod +x wtfcalls.py
```
### Basic Installation (Debian based OS)

Required Python packages:
```bash
su - root
apt install python3-psutil python3-rich python3-textual python3-yaml -y
git clone https://github.com/rtulke/wtfcalls.git
cd wtfcalls
chmod +x wtfcalls.py
```

### Basic Installation (virtual environment)

```bash
git clone https://github.com/rtulke/wtfcalls.git
cd wtfcalls
chmod +x wtfcalls.py
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Activating the environment is not necessary: `./wtfcalls.py` finds `.venv` by itself.


## Usage

### Basic Usage

Run the basic monitoring interface:

```bash
./wtfcalls.py
```

`wtfcalls.py` uses the virtual environment (`.venv` or `venv`) next to it automatically when
the required packages are not installed system wide, so `./wtfcalls.py` and `sudo ./wtfcalls.py`
work without activating it first. Run it as root to see the connections of all users' processes.

### Keys

| Key | Action |
| --- | --- |
| `/` | Search (terms are combined with AND; `Tab` completes, `Enter` applies, empty input clears) |
| `Ctrl+L` | Clear search |
| `Enter` | Details of the selected connection, including the rules that flagged it |
| `s` | Cycle sort order: status, process, in, out, remote port |
| `t` | Switch the traffic columns between totals and bytes per second |
| `e` | Export the connections currently shown to `wtfcalls-export-<time>.json` |
| `a` | Alert history: every flagged connection with time, rules, process (user, executable, command line, parent), traffic and whether it is still open; `Enter` shows one in full |
| `g` | Group by process: one summary row per process with connection count and summed traffic; `Enter` expands or collapses it |
| `l` | Listening ports: which process accepts connections on which port, and from where it is reachable |
| `PgUp` / `PgDn` | Move 10 rows |
| `Home` / `End` | First / last row |
| `o` | Open files of the selected connection's process |
| `k` | Terminate the process of the selected connection: asks first, then `y` = SIGTERM, `K` = SIGKILL |
| `x` | Close only the selected TCP connection, the process keeps running (asks first; Linux, needs root) |
| `Space` | Freeze / unfreeze the display |
| `r` | Refresh now (also unfreezes) |
| `R` | Reset: forget history, traffic and DNS cache |
| `q`, `Esc`, `Ctrl+C` | Quit |

Search terms: process name fragment, PID or port number, IP or hostname fragment,
`new` / `active` / `closed`, `normal` / `trusted` / `suspicious` / `malicious`, `inbound` / `outbound`,
or with a prefix: `pid:` `port:` `ip:` `ipv4:` `ipv6:` `host:` `name:`.

### Traffic columns

`In` / `Out` show real per-socket byte counters (Linux: `ss`, macOS: `nettop`). Sockets without
counters (for example UDP on Linux) show `-`. Nothing is estimated.

### Command Line Options

```
usage: wtfcalls.py [-h] [-4 | -6] [-d SEC] [-n SEC] [-i] [-p SEC] [-c CONFIG] [-e {csv,json,yaml}] [-o EXPORT_FILE] [-a EXPORT_ALERTS] [-q] [-fp FILTER_PROCESS] [-fn FILTER_NAME]
                   [-ft FILTER_PORT] [-fi FILTER_IP] [-fa FILTER_ALERT [FILTER_ALERT ...]] [-fc {in,out}] [--debug]

wtfcalls: Interactive Network Connection Monitor

options:
  -h, --help                              Show this help message and exit
  -4, --ipv4                              Show only IPv4 connections (default: False)
  -6, --ipv6                              Show only IPv6 connections (default: False)
  -d, --delay-closed SEC                  Seconds to keep closed connections displayed (default: 10)
  -n, --delay-new SEC                     Seconds to highlight new connections (default: 10)
  -i, --show-ip                           Disable DNS resolution (show raw IPs only) (default: False)
  -p, --poll-interval SEC                 Seconds between connection polls (default: 1.0)
  -c, --config CONFIG                     Path to security configuration file (JSON or YAML) (default: None)
  -e, --export-format {csv,json,yaml}     Export format for connection data (requires -o) (default: None)
  -o, --export-file EXPORT_FILE           Export the current connections to this file and exit (requires -e) (default: None)
  -a, --export-alerts EXPORT_ALERTS       Export the current security alerts to this file (.json or .yaml) and exit (default: None)
  -q, --quiet                             Do not print status messages in export mode (default: False)
  -fp, --filter-process FILTER_PROCESS    Filter connections by process IDs (comma-separated, supports ranges, e.g. "1-500,3330") (default: None)
  -fn, --filter-name FILTER_NAME          Filter connections by program names (comma-separated) (default: None)
  -ft, --filter-port FILTER_PORT          Filter connections by remote ports (comma-separated, supports ranges, e.g. "80,443,8000-8999") (default: None)
  -fi, --filter-ip FILTER_IP              Filter connections by remote IP addresses (comma-separated, supports CIDR notation, e.g. "192.168.1.0/24,10.0.0.1") (default: None)
  -fa, --filter-alert FILTER_ALERT [FILTER_ALERT ...]
                                          Filter connections by alert type (normal, trusted, suspicious, malicious) (default: None)
  -fc, --filter-connection {in,out}       Filter connections by direction (in=inbound, out=outbound) (default: None)
  --debug                                 Show debug window and write debug messages to wtfcalls.log (default: False)
```

Filters also apply to the export modes (`-e`/`-o`, `-a`). Invalid filter values are reported as errors.

## Project Structure

```
wtfcalls/
├── wtfcalls.py                   # Main executable: arguments, export modes, TUI start
├── wtfcalls_tui.py               # TUI interface (Textual)
├── tracker.py                    # Connection state: new / active / closed
├── filters.py                    # Command-line filters and search matching
├── process_control.py            # Safe signalling of a connection's process
├── connection.py                 # Connection class definitions
├── collector.py                  # Connection collection methods
├── dns_resolver.py               # DNS resolution handling
├── traffic.py                    # Traffic monitoring
├── security.py                   # Security monitoring
├── utils.py                      # Export functions
├── logger.py                     # Syslog logging (currently unused)
├── default_security.yaml         # Example security rules
├── demo/                         # Synthetic demo (demo_app.py) and VHS tape for the README recording
└── tests/                        # pytest suite
```

## Tests

```bash
pip install pytest
python -m pytest tests
```

## Security Features

The security module can detect potentially suspicious connections based on various heuristics. Create a YAML or JSON configuration file:

```yaml
# security_config.yaml
malicious_ips:
  - 198.51.100.123
  - 203.0.113.45

suspicious_ports:
  - 4444
  - 9050
  - 8888

trusted_processes:
  - firefox
  - chrome
  - apt

trusted_connections:
  - process: python3
    ip: 192.168.1.10

custom_rules:
  - name: "High port access"
    description: "Connection to high port number"
    condition: "conn.rp > 50000"
    threat_level: 1
    exceptions: ["torrent", "bittorrent"]
```

Built-in rules can be switched by name with `enable_rules` / `disable_rules`. The rule
"Non-browser on HTTP/HTTPS" is off by default because it flags most ordinary software:

```yaml
enable_rules:
  - "Non-browser on HTTP/HTTPS"
disable_rules:
  - "High data volume"
```

Rule conditions are expressions over `conn` (`conn.pid`, `conn.process_name`, `conn.lip`, `conn.lp`,
`conn.rip`, `conn.rp`, `conn.direction`, `conn.bytes_sent`, `conn.bytes_received`). Only comparisons,
arithmetic, `and`/`or`/`not`, `in`, lists, `len`/`str`/`int`/`abs`/`min`/`max` and the string methods
`lower`/`upper`/`strip`/`startswith`/`endswith` are allowed; anything else is rejected with a warning in
`wtfcalls.log`.

Run with the security configuration:

```bash
./wtfcalls.py --config security_config.yaml
```

## License

This project is licensed under the GPLv3 License.
