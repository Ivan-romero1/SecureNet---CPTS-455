# SecureNet — VirtualBox & OPNsense VM Architecture

This branch preserves the VirtualBox hardware/network definitions (`.vbox`) and sanitized OPNsense router configuration (`opnsense-config.xml`) for the SecureNet enterprise segmentation lab. Because multi-gigabyte `.vdi` virtual disks are excluded from Git, follow the build recipe below to reproduce the environment from clean base images.

> **Architecture Note:** To stay within host RAM limits (8.5 GiB allocated across four VMs), this VirtualBox topology uses a streamlined **three-subnet layout** (`10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24`), combining administrative access into the IT LAN (`10.10.10.0/24`) and assigning Guest to `10.10.30.0/24`. See `main` for the four-subnet Docker evaluation environment used for automated HTTP/3 and iperf benchmarking.

---

## 1. Repository Files

| File | Description |
|---|---|
| `OPNsense-ROuter.vbox` | Gateway VM definition (4096 MB RAM, 4 NICs: NAT + 3 Internal Networks) |
| `IT-Client.vbox` | Trusted IT workstation definition (1536 MB RAM, 2 vCPUs, `intnet-it`) |
| `Web-Server.vbox` | Internal server endpoint definition (1536 MB RAM, 2 vCPUs, `intnet-server`) |
| `Guest-Client.vbox` | Untrusted guest endpoint definition (1536 MB RAM, 2 vCPUs, `intnet-guest`) |
| `opnsense-config.xml` | Sanitized OPNsense 26.7 XML backup (credentials and private keys redacted) |

---

## 2. Network Topology & Addressing

| Network Zone | OPNsense Interface | VirtualBox Network | Subnet | Gateway IP | Endpoint VM | Endpoint Static IP |
|---|---|---|---|---|---|---|
| **WAN (External)** | `le0` (Slot 0) | `NAT` | DHCP (`10.0.2.0/24`) | `10.0.2.2` | — | — |
| **IT / Admin LAN** | `le1` (Slot 1) | `intnet-it` | `10.10.10.0/24` | `10.10.10.1` | `IT-Client` | `10.10.10.10` |
| **Servers (OPT1)** | `le2` (Slot 2) | `intnet-server` | `10.10.20.0/24` | `10.10.20.1` | `Web-Server` | `10.10.20.10` |
| **Guest (OPT2)** | `le3` (Slot 3) | `intnet-guest` | `10.10.30.0/24` | `10.10.30.1` | `Guest-Client` | `10.10.30.10` |

---

## 3. Prerequisites & Base Images

* **Hypervisor:** Oracle VirtualBox 7.2+ (64-bit x86_64 host with hardware virtualization enabled)
* **Router OS:** `OPNsense-26.7-dvd-amd64.iso`
* **Client/Server OS:** `ubuntu-26.04.1-live-server-amd64.iso`

---

## 4. Step-by-Step Reconstruction Guide

### Step 1: Build and Configure `OPNsense-ROuter`
1. Create a new FreeBSD (64-bit) VM named `OPNsense-ROuter` with **4096 MB RAM** and a **20 GB VDI** disk.
2. Configure four network adapters in VirtualBox (**Settings -> Network**):
   * **Adapter 1:** Attached to `NAT` (optional port forward: `127.0.0.1:2222 -> 22`)
   * **Adapter 2:** Attached to `Internal Network`, Name: `intnet-it`
   * **Adapter 3:** Attached to `Internal Network`, Name: `intnet-server`
   * **Adapter 4:** Attached to `Internal Network`, Name: `intnet-guest`
3. Boot from `OPNsense-26.7-dvd-amd64.iso`, install to disk (`installer` / `opnsense`), and reboot.
4. From the OPNsense console menu, use **Option 1 (Assign interfaces)** and **Option 2 (Set interface IP address)** to configure:
   * `le0` (`WAN`): DHCPv4 / DHCPv6
   * `le1` (`LAN`): `10.10.10.1/24`
   * `le2` (`OPT1`): `10.10.20.1/24`
   * `le3` (`OPT2`): `10.10.30.1/24`
5. *(Optional)* To restore `opnsense-config.xml`, replace the `<password>REDACTED</password>` and `<prv>REDACTED</prv>` placeholders or import via the OPNsense Web GUI (**System -> Configuration -> Backups**) from `IT-Client` at `https://10.10.10.1`.

### Step 2: Build `IT-Client` and Clone Endpoints
1. Create an Ubuntu (64-bit) VM named `IT-Client` with **1536 MB RAM**, **2 vCPUs**, a **10 GB VDI** disk, and **Adapter 1** attached to `Internal Network` (`intnet-it`).
2. Install `ubuntu-26.04.1-live-server-amd64.iso` with OpenSSH Server enabled.
3. Temporarily attach a NAT adapter (or use OPNsense NAT routing) to install baseline test packages:
   ```bash
   sudo apt update && sudo apt install -y openssh-server curl iperf3 tcpdump
4. Clone this VM in VirtualBox for the other two defined endpoints.
