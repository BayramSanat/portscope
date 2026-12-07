# portscope

A TCP port scanner written in plain Python (no external packages). Besides finding open ports it reads service banners, checks TLS certificates and points out common misconfigurations, like Redis without a password or Telnet left open.

I started it as a learning project while studying for CEH, to understand what tools like nmap actually do during the scanning and enumeration phase.

![tests](https://github.com/BayramSanat/portscope/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

![terminal output](docs/terminal.svg)

**Only scan systems you own or have permission to test.**

## What it does

- TCP connect scan with a thread pool (no root needed)
- Targets: IP, hostname, CIDR (`10.0.0.0/24`), range (`10.0.0.1-50`) or a file with `-iL`
- Port lists, ranges and presets: `top100` (default), `common`, `web`, `db`, `windows`, `all`
- Detects SSH, FTP, SMTP, POP3, IMAP, HTTP(S), MySQL/MariaDB, Redis and Telnet from their banners, also on non-standard ports
- Reads TLS info: protocol version, cipher, certificate CN, issuer, expiry, self-signed
- Flags findings by severity, for example:
  - Redis responding to `PING` without auth
  - Telnet, FTP and r-services exposed
  - OpenSSH older than 7.8 (CVE-2018-15473 user enumeration)
  - expired / self-signed certificates, missing HSTS
  - version numbers leaked in `Server` and `X-Powered-By` headers
  - exposed databases, SMB, RDP, Docker API, Elasticsearch, MongoDB, Memcached
- `--discover` finds live hosts with a TCP "ping" before scanning
- Saves results as JSON, CSV or an HTML report

## Install

```bash
git clone https://github.com/BayramSanat/portscope.git
cd portscope
pip install .
```

You can also run it without installing: `python -m portscope --help`

## Usage

```bash
portscope scanme.nmap.org
portscope 192.168.1.0/24 --discover -p web
portscope 10.0.0.5 -p 1-1024,3306,8080 -o report.html
portscope 192.168.1.10-50 -t 400 --timeout 0.5 -o scan.json -o scan.csv
```

| Option | |
| --- | --- |
| `-p` | ports, ranges or presets (default `top100`) |
| `-t` | number of threads (default 200) |
| `--timeout` | connect timeout in seconds (default 1.0) |
| `--discover` | skip hosts that don't respond |
| `--no-banner` | only check if ports are open |
| `-iL FILE` | read targets from a file |
| `-o FILE` | save as `.json`, `.csv` or `.html` (can be used more than once) |
| `--no-color`, `-q` | plain output / no logo and progress bar |

## Test lab

`examples/lab.py` starts some fake services on localhost (FTP, SSH, Telnet, MySQL, Redis without auth and an old Apache/PHP server). They only send a greeting, nothing else, so it's a safe way to try the scanner.

```bash
python examples/lab.py                                    # terminal 1
python -m portscope 127.0.0.1 -p lab -o lab-report.html   # terminal 2
```

The HTML report from the lab looks like this ([example file](examples/sample-report.html)):

![HTML report](docs/html-report.svg)

## How it works

- `targets.py` parses targets and port specs using the `ipaddress` module
- `scanner.py` tries a full TCP handshake on every host/port pair. If the handshake completes the port is **open**, if the host answers with RST it's **closed**, and if nothing comes back before the timeout it's **filtered**
- For open ports it reads the banner. Some services talk first (SSH, FTP, MySQL); for others it sends a probe (HTTP `GET`, Redis `PING`). Known TLS ports are wrapped with `ssl` to read the certificate
- `services.py` has the port names, presets and the risk notes
- `report.py` prints the results and writes JSON/CSV/HTML

## Tests

```bash
python -m unittest discover -v
```

The tests start real TCP and HTTP servers on localhost. GitHub Actions runs them on Linux and Windows.

## Todo

- [ ] UDP scan (DNS, SNMP, NTP)
- [ ] anonymous FTP login check
- [ ] `--diff` to compare two scans
- [ ] look up CVEs for detected versions

## Türkçe

Saf Python ile yazılmış bir port tarayıcı. Açık portları bulur, servislerin banner bilgisini okur, TLS sertifikalarını kontrol eder ve şifresiz Redis, açık Telnet, eski OpenSSH gibi riskleri önem derecesine göre listeler. Sonuçları JSON, CSV veya HTML rapor olarak kaydedebilir. Denemek için `examples/lab.py` ile kendi bilgisayarında sahte servisler başlatıp `python -m portscope 127.0.0.1 -p lab` ile tarayabilirsin. Sadece kendi sistemlerini veya izin aldığın sistemleri tara.

## License

MIT
