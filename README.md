# SecureNet — CPTS 455

This repository is a small Docker lab for learning and checking routed firewall
rules between IT, management, server, and guest networks. It is scaffolding for
experiments—not a finished enterprise network, production firewall, or VLAN lab.

The [original project proposal](docs/project-proposal.pdf) describes the team's
goals and initial VM-based plan. The Docker scaffolding below is a starting
point for that work, not a completed implementation of the proposal.

**Know the current limits:** the default router is a Linux container; it is not
OPNsense and the optional OPNsense setup is not integrated with this lab.
Caddy is configured for HTTP/3, but the stock client curl usually has no HTTP/3
support. The test reports `SKIP` for QUIC in that case; HTTP/3 policy is not
fully tested or implemented by the default client. Docker bridges here are
separate networks, not VLAN-tagged links.

## 1. Install the prerequisites

Install Git, Docker with Compose v2, and Python 3.9 or newer. Use the official
installation instructions for your operating system:

| Tool | Official instructions |
|---|---|
| Git | [git-scm.com/downloads](https://git-scm.com/downloads) |
| Docker Engine and Compose plugin (Linux) | [Docker Engine](https://docs.docker.com/engine/install/) |
| Docker Desktop (Mac or Windows) | [Docker Desktop](https://docs.docker.com/get-started/get-docker/) |
| OrbStack (Mac alternative) | [orbstack.dev](https://orbstack.dev/) |
| Python | [python.org/downloads](https://www.python.org/downloads/) |

On Windows, Docker Desktop should use **Linux containers** (the default) and
its WSL 2 backend. You do not need to open a WSL shell or install Bash for the
steps below; run them in PowerShell. On Mac, use Docker Desktop or OrbStack.
On Linux, use Docker Engine and its Compose plugin.

Open a new terminal after installation and check that the tools are available:

```text
git --version
docker --version
docker compose version
docker info
docker info --format '{{.OSType}}'
```

`docker info` should show a running Docker Engine. The last command should print
`linux` (Docker Desktop on Mac and Windows runs a Linux engine in its VM). Python check:

```powershell
# Windows PowerShell
py -3 --version
```

```sh
# macOS or Linux
python3 --version
```

Python should report 3.9 or newer. If `docker info` cannot connect, start
Docker Desktop or the Linux Docker service before continuing.

## 2. Clone the project

Run these commands in a terminal. The clone command creates the project folder:

```sh
git clone https://github.com/Ivan-romero1/SecureNet---CPTS-455.git
cd SecureNet---CPTS-455
```

Use PowerShell on Windows, or Terminal on macOS/Linux.

## 3. Check the configuration and start the lab

No `.env` file is needed for the default lab. The checked-in defaults select the
`segmented` policy. In particular, do not set the optional `OPNSENSE_IMAGE`
placeholder just to start the normal lab.

First validate the Compose configuration, then build and start the services:

```powershell
# Windows PowerShell
py -3 lab.py config
py -3 lab.py up
py -3 lab.py status
```

```sh
# macOS or Linux
python3 lab.py config
python3 lab.py up
python3 lab.py status
```

`config` normally succeeds without printing anything. `up` may take a few
minutes the first time while Docker downloads base images and builds the lab.
`status` should show six running services: `router`, `web`, `iperf`,
`it-client`, `management-client`, and `guest-client`. There is no browser URL
on the host: the web service is only reachable from inside the lab networks.

## 4. Run the checks

Run the test from the project folder while the lab is running:

```powershell
# Windows PowerShell
py -3 lab.py test
```

```sh
# macOS or Linux
python3 lab.py test
```

Expected ending:

```text
PASS: required policy smoke checks completed
```

The test checks that IT and management can reach the server over HTTPS, guest
cannot, and IT can reach the iperf server while guest cannot. It also checks
that `block-quic` removes the UDP/443 allow rule while TCP/443 still works.
You may see this explicit limitation:

```text
SKIP: curl lacks a compiled-in HTTP/3 feature; QUIC checks are unavailable, not passed.
```

That is expected with the stock client image: it is not a QUIC pass. The test
changes policies while running and always leaves the lab in `segmented` policy.

## 5. Stop the lab

When finished, stop and remove its containers and networks:

```powershell
# Windows PowerShell
py -3 lab.py down
```

```sh
# macOS or Linux
python3 lab.py down
```

Run `lab.py up` again to restart it. `down` does not delete the named Caddy
volumes or files in `artifacts/`.

## What the lab connects

Each network is a separate internal Docker bridge. The router container has an
interface on each network and applies Linux forwarding rules. Endpoints have
routes through the router so their inter-network traffic crosses those rules.
These are **not VLANs**, and the lab is not a host-security boundary: a Docker
host administrator can bypass container policy.

| Network | Subnet | Router | Endpoint |
|---|---|---|---|
| IT | `10.10.10.0/24` | `10.10.10.1` | IT client `10.10.10.10` |
| Servers | `10.10.20.0/24` | `10.10.20.1` | Web `10.10.20.10`, iperf `10.10.20.11` |
| Management | `10.10.30.0/24` | `10.10.30.1` | Management client `10.10.30.10` |
| Guest | `10.10.40.0/24` | `10.10.40.1` | Guest client `10.10.40.10` |

The fixture served by Caddy is plain text. Its certificate is private to the
lab, so lab curl commands use `-k` to accept it; do not use that option as a
general browsing or security practice.

## Optional: check the web service manually

These commands run curl inside a lab client, not on your host. From the project
folder, IT should receive the fixture text:

```powershell
# Windows PowerShell
docker compose exec -T it-client curl -kfsS --resolve web.lab:443:10.10.20.10 --connect-timeout 3 --max-time 5 --http1.1 https://web.lab/
```

```sh
# macOS or Linux
docker compose exec -T it-client curl -kfsS --resolve web.lab:443:10.10.20.10 --connect-timeout 3 --max-time 5 --http1.1 https://web.lab/
```

Expected output:

```text
SecureNet lab web endpoint. This fixture is intentionally plain static content.
```

Guest access is expected to time out (curl exit code 28):

```sh
docker compose exec -T guest-client curl -kfsS --resolve web.lab:443:10.10.20.10 --connect-timeout 3 --max-time 5 --http1.1 https://web.lab/
```

The host cannot use `https://web.lab/`: the lab does not publish web ports to
the host.

## Optional: try firewall policies

Run one policy command from the project folder. Each changes active router
rules and clears existing connection-tracking state (active connections may
drop). The standard test also changes policy and restores `segmented` at the
end.

| Policy | IT and management to server | Guest to server |
|---|---|---|
| `baseline` | All protocols and ports | Denied |
| `segmented` (default) | TCP/443, UDP/443, TCP/5201, UDP/5201 | Denied |
| `block-quic` | TCP/443 and TCP/5201; UDP/443 blocked, UDP/5201 allowed | Denied |

```powershell
# Windows PowerShell: replace MODE with baseline, segmented, or block-quic
py -3 lab.py policy MODE
```

```sh
# macOS or Linux
python3 lab.py policy MODE
```

## Optional: packet capture

Start capture before generating test traffic, then stop it to finish writing
`artifacts/lab.pcap`. Starting capture overwrites that file if it already
exists. Open it yourself in Wireshark; captures may contain sensitive traffic,
so keep them local and do not publish them.

```powershell
# Windows PowerShell
py -3 lab.py capture start
py -3 lab.py test
py -3 lab.py capture stop
```

```sh
# macOS or Linux
python3 lab.py capture start
python3 lab.py test
python3 lab.py capture stop
```

## Optional: sample measurements

`measure` writes a timestamped CSV under `artifacts/` (for example,
`artifacts/measurements-20261118T120000Z.csv`). Current samples cover TCP HTTP
response timings and TCP iperf throughput, plus tool versions and router
forwarding rules. They do not measure QUIC or packet loss, and are not a
complete benchmark.

```powershell
# Windows PowerShell
py -3 lab.py measure
```

```sh
# macOS or Linux
python3 lab.py measure
```

## Troubleshooting

- **Docker is unavailable:** start Docker Desktop, or start the Docker Engine
  service on Linux. Retry `docker info`.
- **Python command not found:** on Windows use `py -3`; on macOS/Linux use
  `python3`. Install Python 3.9+ if neither is available.
- **A service fails to start:** inspect its recent logs:
  `docker compose logs --tail 50 router web iperf`
- **Guest curl times out:** that is the expected denied-access result. IT curl
  should return the fixture text.
- **HTTP/3 says `SKIP`:** expected with the stock client curl; it means QUIC
  was not tested, not that it passed.
- **Docker cannot create a network:** a VPN or another Docker network may
  already use one of the lab subnets. Ask your course team before changing
  subnets; the addresses are referenced in several files and scripts.
- **Docker Desktop cannot mount project files:** check that the project folder
  is allowed in Docker Desktop's file-sharing settings.
- **Port 10443:** this is only for the separate optional OPNsense GUI, not the
  normal lab web service.

The lab has been exercised on macOS with OrbStack. Windows and Linux host
setups have not been verified here, so this guide does not promise identical
behavior on every machine.

## OPNsense evaluation (separate and optional)

The default Linux router lab does not use OPNsense. `compose.opnsense.yaml` is
a separate evaluation and does not join, route, or replace the core lab. It
needs an explicitly reviewed image tag and runs `linux/amd64` with elevated
network permissions; do not launch it casually, especially on an ARM Mac.
Configuration persistence has not been verified, and removing its container
loses its writable state. Do not import real configuration backups or
credentials. Read the [upstream project instructions](https://github.com/koichirok/docker-opnsense)
before attempting that evaluation.
