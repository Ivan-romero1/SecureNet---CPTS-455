### Runtime Segmentation Proof

#### 1. Authorized IT Traffic (`IT-Client` `10.10.10.10` -> `Web-Server` `10.10.20.10`)
OPNsense permits inter-subnet traffic from `LAN` (`10.10.10.0/24`) to `OPT1` (`10.10.20.0/24`), returning `0% packet loss` with `ttl=63` (confirming Layer 3 routing through `OPNsense-ROuter`):

![IT-Client Allowed Ping Proof](it-clientdemo.png)

#### 2. Isolated Guest Traffic (`Guest-Client` `10.10.30.10` -> `Web-Server` `10.10.20.10`)
OPNsense's default-deny policy on `OPT2` (`10.10.30.0/24`) drops inter-subnet packets destined for `OPT1` (`10.10.20.0/24`), resulting in `100% packet loss` while local interface connectivity remains intact:

![Guest-Client Blocked Ping Proof](guest-clientdemo.png)
