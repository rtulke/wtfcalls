# WTF Calls

<b>W</b>hat <b>T</b>he <b>F</b>uck Calls is a tool for live security and monitoring of network connections and processes.

![Demo](/demo/wtfcalls.gif)


## Features

- **Live Connection Monitoring**: Detect, filter and display all network connections in real-time
- **TUI Interface**: Textual user interface with search, sorting, a detail view per connection and freeze
- **Security Analysis**: Detect potentially suspicious connections based on configurable rules, and see which rule fired
- **Traffic Monitoring**: Real per-connection byte counters, as totals or bytes per second
- **Traffic Charts**: In/out over time for everything or a single process, from the last minute up to four weeks
- **Process Control**: Terminate the process behind a connection (with confirmation)
- **Process Tracing**: Watch the system calls of a process live (strace, Linux)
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

`python -m wtfcalls` works as well once the package is installed.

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
| `s` | Sort dialog: choose any column with `↑`/`↓`, `Space` selects it, `←`/`→` switches ascending/descending, `Enter` applies |
| `c` | Traffic chart of all connections (see below) |
| `p` | Traffic chart of the selected connection's process |
| `+` / `-` | Refresh more often / less often at a fixed interval (0.1s to 60s) |
| `A` | Automatic refresh interval on / off (automatic is the default; `-p SEC` starts with a fixed one) |
| `t` | Switch the traffic columns between totals and bytes per second |
| `e` | Export the connections currently shown to `wtfcalls-export-<time>.json` |
| `a` | Alert history: every flagged connection with time, rules, process (user, executable, command line, parent), traffic and whether it is still open; `Enter` shows one in full |
| `g` | Group by process: one summary row per process with connection count and summed traffic; `Enter` expands or collapses it |
| `l` | Listening ports: which process accepts connections on which port, and from where it is reachable |
| `PgUp` / `PgDn` | Move 10 rows |
| `Home` / `End` | First / last row |
| `o` | Open files of the selected connection's process |
| `T` | Trace the system calls of the selected connection's process live (strace, see below) |
| `k` | Terminate the process of the selected connection: asks first, then `y` = SIGTERM, `K` = SIGKILL |
| `x` | Close only the selected TCP connection, the process keeps running (asks first; Linux, needs root) |
| `Space` | Freeze / unfreeze the display |
| `r` | Refresh now (also unfreezes) |
| `R` | Reset: forget history, traffic and DNS cache |
| `q`, `Esc`, `Ctrl+C` | Quit |

Search terms: process name fragment, PID or port number, IP or hostname fragment,
`new` / `active` / `closed`, `normal` / `trusted` / `suspicious` / `malicious`, `inbound` / `outbound`,
or with a prefix: `pid:` `port:` `ip:` `ipv4:` `ipv6:` `host:` `name:`.

### Automatic refresh interval

By default the interval is chosen after every poll: polling may take
about 10% of the time, so the interval is at least ten times the duration of a poll and never
below 0.25s. That fastest interval is used while connections open or close and while a traffic
chart is shown; when nothing changes it grows step by step to 2s. The status bar shows the
current value (`Refresh: auto 0.5s`). For a fixed interval start with `-p SEC` (for example
`-p 1`) or press `+` / `-`; `A` switches the automatic mode on and off.

### Traffic charts

`c` shows incoming traffic above and outgoing traffic below a common zero line (each half with
its own scale), `p` the same for
the process of the selected row (in the grouped view: the selected process).

| Key | Action |
| --- | --- |
| `←` / `→` | Shorter / longer time range: 1m, 5m, 15m, 1h, 6h, 1d, 7d, 4w (`1`-`8` select one directly) |
| `m` | Switch between In + Out, In only, Out only (`b`, `i`, `o` select one directly) |
| `Esc` | Close |

The chart moves with every refresh; the automatic interval stays at its fastest while a chart
is open. The history is kept in memory only: it starts when wtfcalls starts and `R` clears it.
Only sockets with real byte counters are included (see below).

### Tracing a process

`T` attaches `strace` to the process of the selected connection (including its threads and
children) and shows its system calls as they happen: which addresses it connects to, what it
sends and receives, which files it opens. File descriptors are shown with what they are (path,
or both ends of a socket). Failed calls are red.

| Key | Action |
| --- | --- |
| `n` / `f` / `p` / `a` | Show network calls (default), file calls, process and signal calls, or all calls |
| `Space` | Pause the display (lines keep being collected) |
| `c` | Clear |
| `Esc` | Close and detach from the process |

Linux only and `strace` must be installed. Attaching to a running process usually needs root
(`sudo ./wtfcalls.py`); for your own processes it also works with `kernel.yama.ptrace_scope=0`.
A traced process runs slower while the trace is open, and a process can only be traced by one
tool at a time.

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
  -p, --poll-interval SEC                 Seconds between connection polls, or 'auto' to adapt to load and activity (default: auto)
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
wtfcalls.py                   # Runs the program from a checkout (uses ./.venv automatically)
wtfcalls/                     # The package
├── cli.py                    # Arguments, export modes, TUI start
├── tui.py                    # TUI interface (Textual)
├── tracker.py                # Connection state: new / active / closed, listening sockets
├── filters.py                # Command-line filters and search matching
├── connection.py             # Connection class definitions
├── collector.py              # Connection collection (psutil, lsof fallback)
├── traffic.py                # Per-connection traffic counters
├── pacing.py                 # Automatic refresh interval
├── history.py                # Traffic over time (total and per process)
├── chart.py                  # Draws the traffic charts
├── security.py               # Security rules and alerts
├── trace.py                  # System call tracing (strace)
├── process_control.py        # Process context, open files, kill, closing a connection
├── dns_resolver.py           # DNS resolution handling
├── logfile.py                # Log file handler with fallback directory
├── utils.py                  # Export functions
└── logger.py                 # Syslog logging (currently unused)
default_security.yaml         # Example security rules
demo/                         # Synthetic demo (demo_app.py) and VHS tape for the recording
tests/                        # pytest suite
```

## Log files

`wtfcalls_security.log` (security alerts) and `wtfcalls.log` (warnings, errors, `--debug`) are
written to the current directory, and only once there is something to log. If that directory
cannot be written to (for example a network share that does not accept root), they go to
`~/.local/state/wtfcalls/` instead (`$XDG_STATE_HOME/wtfcalls/` if set).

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
