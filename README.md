# Enterprise Network Security Architecture & Multi-Layer Hardening Lab

A comprehensive, multi-zone enterprise network security topology designed and implemented in **Cisco Packet Tracer**. This project demonstrates defense-in-depth across Layer 2, Layer 3, perimeter firewalling, centralized AAA, intrusion prevention, and encrypted site-to-site connectivity.

## 📋 Table of Contents

1. [Project Overview](#-project-overview)
2. [Key Features & Security Controls](#-key-features--security-controls)
3. [IP Addressing & VLSM Scheme](#-ip-addressing--vlsm-scheme)
4. [Device Standards & Credentials](#-device-standards--credentials)
5. [Security Architecture Breakdown](#-security-architecture-breakdown)
   * [Cisco ASA Perimeter Firewall](#1-cisco-asa-5506-x-perimeter-firewall)
   * [Site-to-Site IPsec VPN](#2-site-to-site-ipsec-vpn-r2--r11)
   * [Zone-Based Policy Firewall & IPS](#3-zone-based-policy-firewall-r6--ios-ips-r4)
   * [Layer 2 Security & VLANs](#4-layer-2-security--vlan-segmentation)
   * [DHCP Services](#5-dhcp-services-r5)
6. [Verification Commands](#-verification-commands)
7. [Future Enhancements](#-future-enhancements)

## 🎯 Project Overview

This lab simulates a segmented enterprise infrastructure featuring **12 routers**, a **Cisco ASA 5506-X firewall**, redundant Layer 2 switches, multiple security servers (TACACS+, RADIUS, Syslog/NTP, Web), and end-user workstations. All routing, switching, and perimeter policies are built around strict least-privilege access and industry-standard hardening practices.

```cisco
! Core OSPF Backbone & Dual-Stack IPv6 Baseline (Representative Router Snippet)
router ospf 1
 router-id 10.10.10.1
 passive-interface default
 no passive-interface GigabitEthernet0/0
 network 10.10.10.0 0.0.0.255 area 0
!
ipv6 unicast-routing
interface GigabitEthernet0/1
 ipv6 address 2001:db8:7::1/64
 ipv6 enable
```

## 🛡️ Key Features & Security Controls

* **Routing & Addressing:** VLSM subnetting (`10.10.10.0/24`), OSPF Area 0 with per-interface MD5 authentication, and dual-stack IPv6 (`2001:db8:7::/64`) on the R7 segment.
* **Perimeter & Internal Firewalls:** Cisco ASA 5506-X (`inside`/`dmz`/`outside` zones, PAT, static DMZ NAT, MPF ICMP inspection, ACLs) and Zone-Based Policy Firewall (ZPF) on R6.
* **Intrusion Prevention:** Cisco IOS IPS deployed on R4 (upgraded to ISR1941).
* **Encrypted Connectivity:** Site-to-site IPsec VPN (IKEv1, AES-256, SHA, DH Group 5) between R2 and R11.
* **Identity & Monitoring:** Centralized AAA (TACACS+/RADIUS on R3) with local fallback, Role-Based CLI Views, Syslog, and authenticated NTP.
* **Layer 2 Hardening:** VLAN segmentation (Native VLAN 99, BlackHole VLAN 1000), Port Security, DHCP Snooping, Dynamic ARP Inspection (DAI), IP Source Guard, and STP BPDU Guard.

```cisco
! OSPF MD5 Auth, AAA & Logging Baseline (Representative Hardening Snippet)
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
!
interface GigabitEthernet0/0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 cisco12345
!
logging host 10.10.10.37
ntp authenticate
ntp server 10.10.10.37 key 1
```

## 🗺️ IP Addressing & VLSM Scheme

### End Devices & Servers

| Device | Role / Zone | Interface | IPv4 Address | Subnet Mask | Default Gateway | IPv6 Address |
| ----- | ----- | ----- | ----- | ----- | ----- | ----- |
| **tacacs** | AAA Server | `Fa0` | `10.10.10.35` | `255.255.255.248` | `10.10.10.33` | N/A |
| **radius** | AAA Server | `Fa0` | `10.10.10.36` | `255.255.255.248` | `10.10.10.33` | N/A |
| **syslog&ntp** | Logging / Time | `Fa0` | `10.10.10.37` | `255.255.255.248` | `10.10.10.33` | N/A |
| **web** | Web Server | `Fa0` | `10.10.10.67` | `255.255.255.248` | `10.10.10.65` | N/A |
| **Server0** | ASA DMZ Server | `Fa0` | `10.10.10.99` | `255.255.255.248` | `10.10.10.97` | N/A |
| **PC0** | Internal LAN | `Fa0` | `10.10.10.43` | `255.255.255.248` | `10.10.10.41` | N/A |
| **PC1** | R2 VPN LAN | `Fa0` | `10.10.10.51` | `255.255.255.248` | `10.10.10.49` | N/A |
| **PC2** | Internal LAN | `Fa0` | `10.10.10.59` | `255.255.255.248` | `10.10.10.57` | N/A |
| **PC3** | L2-SEC (VLAN 10) | `Fa0` | `10.10.10.18` | `255.255.255.248` | `10.10.10.17` | N/A |
| **PC4** | L2-SEC (VLAN 20) | `Fa0` | `10.10.10.26` | `255.255.255.248` | `10.10.10.25` | N/A |
| **PC5** | Internal LAN | `Fa0` | `10.10.10.75` | `255.255.255.248` | `10.10.10.73` | N/A |
| **PC6–PC10** | R7 Dual-Stack LAN | `Fa0` | `10.10.10.3–.7` | `255.255.255.240` | `10.10.10.1` | `2001:db8:7::3–::7/64` |
| **PC11** | R11 VPN LAN | `Fa0` | `10.10.10.83` | `255.255.255.248` | `10.10.10.81` | N/A |
| **PC12** | ASA Inside LAN | `Fa0` | `10.10.10.91` | `255.255.255.248` | `10.10.10.89` | N/A |

### ASA0 Interface Mapping

| Interface | Zone (`nameif`) | Security Level | IP Address | Subnet Mask |
| ----- | ----- | ----- | ----- | ----- |
| `GigabitEthernet1/1` | `outside` | `0` | `10.10.10.153` | `255.255.255.252` |
| `GigabitEthernet1/2` | `inside` | `100` | `10.10.10.89` | `255.255.255.248` |
| `GigabitEthernet1/3` | `dmz` | `70` | `10.10.10.97` | `255.255.255.248` |

```cisco
! R9 Return Routing for ASA Inside, DMZ & Static NAT VIP
ip route 10.10.10.88 255.255.255.248 10.10.10.153
ip route 10.10.10.96 255.255.255.248 10.10.10.153
ip route 209.165.200.227 255.255.255.255 10.10.10.153
```

## 🔑 Device Standards & Credentials

* **Domain Name:** `cisco`
* **Admin Username:** `admin`
* **Standard Password / Secret:** `cisco12345` *(enforced 10-character minimum length)*
* **Management Access:** SSHv2 only (RSA 2048-bit keys on ASA), `exec-timeout` configured.

```cisco
! IOS Management Hardening Baseline
security passwords min-length 10
ip domain name cisco
username admin privilege 15 secret cisco12345
crypto key generate rsa modulus 2048
ip ssh version 2
line vty 0 4
 transport input ssh
 exec-timeout 5 0
 login local
```

## ⚙️ Security Architecture Breakdown

### 1. Cisco ASA 5506-X Perimeter Firewall

* **Routing:** Default static route pointing to `R9` (`10.10.10.154`).
* **NAT Policies:**
  * Dynamic PAT (`INSIDE-NET`): `10.10.10.88/29` → `outside` interface.
  * Static NAT (`DMZ-SERVER`): `10.10.10.99` → `209.165.200.227` *(lab-mapped VIP)*.
* **MPF & ACLs:** Enabled `inspect icmp` in `global_policy` and applied `OUTSIDE-DMZ` inbound on `outside` permitting traffic to `Server0` (`10.10.10.99`).
* **Management:** Local AAA SSH console auth, SSH restricted to `inside` (`10.10.10.88/29`), HTTP/ASDM restricted to `inside`.

> **Note:** For full bidirectional reachability, ensure **R9** has static return routes for `10.10.10.88/29` and `10.10.10.96/29` via `10.10.10.153`.

```cisco
hostname ASA0
domain-name cisco
enable password cisco12345
username admin password cisco12345 privilege 15
!
interface GigabitEthernet1/1
 nameif outside
 security-level 0
 ip address 10.10.10.153 255.255.255.252
 no shutdown
interface GigabitEthernet1/2
 nameif inside
 security-level 100
 ip address 10.10.10.89 255.255.255.248
 no shutdown
interface GigabitEthernet1/3
 nameif dmz
 security-level 70
 ip address 10.10.10.97 255.255.255.248
 no shutdown
!
route outside 0.0.0.0 0.0.0.0 10.10.10.154 1
!
object network INSIDE-NET
 subnet 10.10.10.88 255.255.255.248
 nat (inside,outside) dynamic interface
object network DMZ-SERVER
 host 10.10.10.99
 nat (dmz,outside) static 209.165.200.227
!
access-list OUTSIDE-DMZ extended permit ip any host 10.10.10.99
access-group OUTSIDE-DMZ in interface outside
!
policy-map global_policy
 class inspection_default
  inspect icmp
!
aaa authentication ssh console LOCAL
crypto key generate rsa modulus 2048
ssh version 2
ssh timeout 10
ssh 10.10.10.88 255.255.255.248 inside
http server enable
http 10.10.10.88 255.255.255.248 inside
```

### 2. Site-to-Site IPsec VPN (R2 ↔ R11)

* **Peers:** `R2` (`10.10.10.109`) ↔ `R11` (`10.10.10.150`) via `Serial0/1/0`.
* **Phase 1 (IKEv1 Policy 10):** AES-256, SHA, DH Group 5, Pre-Shared Key (`cisco12345`), Lifetime `3600s`.
* **Phase 2 (IPsec):** `esp-aes 256 esp-sha-hmac` (`tunnel` mode).
* **Interesting Traffic:** `10.10.10.48/29` (`PC1` LAN) ↔ `10.10.10.80/29` (`PC11` LAN). No GRE or OSPF over the tunnel.

```cisco
crypto isakmp policy 10
 encr aes 256
 hash sha
 authentication pre-share
 group 5
 lifetime 3600
crypto isakmp key cisco12345 address 10.10.10.150
!
ip access-list extended VPN-TRAFFIC
 permit ip 10.10.10.48 0.0.0.7 10.10.10.80 0.0.0.7
!
crypto ipsec transform-set TS-AES256 esp-aes 256 esp-sha-hmac
 mode tunnel
!
crypto map VPN-MAP 10 ipsec-isakmp
 set peer 10.10.10.150
 set transform-set TS-AES256
 match address VPN-TRAFFIC
!
interface Serial0/1/0
 crypto map VPN-MAP
```

### 3. Zone-Based Policy Firewall (R6) & IOS IPS (R4)

* **ZPF (R6):** Strict zone isolation across `IN`, `OUT`, and `DMZ` zones.
* **IOS IPS (R4):** Upgraded hardware platform to `ISR1941` to support signature-based intrusion prevention.

```cisco
! Zone-Based Policy Firewall (R6)
zone security IN
zone security OUT
zone security DMZ
!
class-map type inspect match-any IN-TO-OUT-CM
 match protocol tcp
 match protocol udp
 match protocol icmp
!
policy-map type inspect IN-TO-OUT-PM
 class type inspect IN-TO-OUT-CM
  inspect
!
zone-pair security IN-TO-OUT source IN destination OUT
 service-policy type inspect IN-TO-OUT-PM
!
! IOS IPS Baseline (R4)
ip ips name IOS-IPS
ip ips config location flash:ips
```

### 4. Layer 2 Security & VLAN Segmentation

* **VLANs:** Data VLANs `10` & `20`, Native/Management VLAN `99`, unused ports assigned to BlackHole VLAN `1000` and shut down.
* **Defenses:** Port Security, DHCP Snooping (trusted uplinks only), Dynamic ARP Inspection (DAI), IP Source Guard, and STP BPDU Guard.

```cisco
vlan 10
 name DATA_VLAN10
vlan 20
 name DATA_VLAN20
vlan 99
 name NATIVE_MGMT
vlan 1000
 name BLACKHOLE
!
ip dhcp snooping
ip dhcp snooping vlan 10,20
ip arp inspection vlan 10,20
!
interface range FastEthernet0/1 - 24
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
 ip verify source
 spanning-tree bpduguard enable
```

### 5. DHCP Services (R5)

* **Pools:** `L2SEC_VLAN10` (`10.10.10.16/29`, GW `.17`) and `L2SEC_VLAN20` (`10.10.10.24/29`, GW `.25`).
* **Exclusions:** `10.10.10.17–.20` and `10.10.10.25–.27` reserved for gateways, SVIs, and static assignments.

```cisco
ip dhcp excluded-address 10.10.10.17 10.10.10.20
ip dhcp excluded-address 10.10.10.25 10.10.10.27
!
ip dhcp pool L2SEC_VLAN10
 network 10.10.10.16 255.255.255.248
 default-router 10.10.10.17
 domain-name cisco
!
ip dhcp pool L2SEC_VLAN20
 network 10.10.10.24 255.255.255.248
 default-router 10.10.10.25
 domain-name cisco
```

## 🔍 Verification Commands

| Component | Device(s) | Command |
| ----- | ----- | ----- |
| **OSPF & Routing** | All Routers | `show ip ospf neighbor`, `show ip route` |
| **DHCP Leases** | `R5` / `S1`, `S6` | `show ip dhcp binding`, `show ip dhcp snooping binding` |
| **IPsec VPN** | `R2`, `R11` | `show crypto isakmp sa`, `show crypto ipsec sa` |
| **ASA Firewall** | `ASA0` | `show route`, `show nat`, `show xlate`, `show access-list OUTSIDE-DMZ` |
| **IPv6 Dual-Stack** | `R7`, `PC6–PC10` | `show ipv6 interface brief`, `ping 2001:db8:7::1` |

## 🚀 Future Enhancements

* Assign a dedicated public/WAN `/29` subnet between `ASA0` and `R9` so `DMZ-SERVER` static NAT uses a unique VIP rather than the lab-mapped IP.
* Tighten `OUTSIDE-DMZ` ACL to permit only required application ports (e.g., `TCP/80`, `TCP/443`, `TCP/21`).
* Add automated configuration backups and centralized SNMPv3 monitoring.

*Built as part of an advanced Network Security Engineering portfolio project.*