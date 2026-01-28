# WiFi Pentest Tool
```
██╗    ██╗███████╗██╗   ██╗██╗████████╗███████╗ ██████╗ 
██║    ██║██╔════╝██║   ██║██║╚══██╔══╝██╔════╝██╔════╝ 
██║ █╗ ██║███████╗██║   ██║██║   ██║   ███████╗███████╗
██║███╗██║╚════██║██║   ██║██║   ██║   ╚════██║██╔═══██╗
╚███╔███╔╝███████║╚██████╔╝██║   ██║   ███████║╚██████╔╝
 ╚══╝╚══╝ ╚══════╝ ╚═════╝ ╚═╝   ╚═╝   ╚══════╝ ╚═════╝ 
```

## Overview
Automated WiFi penetration testing tool that creates rogue access points (Evil Twin) for security research and authorized testing.

## Features
- ✓ Automated network scanning with airodump-ng
- ✓ Evil Twin AP creation (SSID cloning)
- ✓ DHCP server (automatic IP assignment)
- ✓ Real-time client monitoring
- ✓ Session logging with timestamps
- ✓ Color-coded terminal output
- ✓ Graceful cleanup on exit

## Requirements
```bash
# Debian/Ubuntu
sudo apt install hostapd dnsmasq aircrack-ng python3-scapy

# Arch Linux
sudo pacman -S hostapd dnsmasq aircrack-ng python-scapy

# Fedora/RHEL
sudo dnf install hostapd dnsmasq aircrack-ng python3-scapy
```

**Hardware:**
- Wireless adapter supporting AP mode (recommended: Alfa AWUS036NHA, TP-Link TL-WN722N v1)
- Root privileges

## Installation
```bash
chmod +x wifi_pentest.py
```

## Usage
```bash
sudo python3 wifi_pentest.py
```

**Interactive workflow:**
1. Select wireless interface
2. Scan nearby networks (15 seconds)
3. Choose target network to clone
4. Fake AP starts broadcasting
5. Monitor connected clients
6. Press Ctrl+C to stop and cleanup

## What It Does

### 1. Network Scanning
Scans for nearby WiFi networks using airodump-ng and displays:
- SSID (network name)
- BSSID (MAC address)
- Channel
- Signal strength
- Encryption type

### 2. Evil Twin AP
Creates a fake access point that:
- Clones target network's SSID
- Uses same channel as target
- Broadcasts WPA2 password: `TestLabPass`
- Assigns IPs via DHCP (192.168.100.x)

### 3. Client Monitoring
Tracks connected devices:
- MAC address
- Assigned IP
- Hostname (if available)
- Connection timestamp
- Packet count

## Output Structure
```
wifi_pentest_logs/
└── session_YYYY-MM-DD_HH-MM-SS.log
```

Log includes:
- Target network details
- AP start/stop times
- Connected clients
- All activities timestamped

## Testing Scenarios

**Authorized Use Cases:**
- Security awareness training
- Wireless security assessments
- Red team exercises
- Pentesting with permission
- Research in isolated labs

**What you can test:**
- Employee susceptibility to Evil Twin attacks
- Wireless security policies effectiveness
- Auto-connect behavior on devices
- Network segmentation

## Configuration
Edit these variables in the script:
```python
Config.PASSWORD = "TestLabPass"  # AP password
Config.CHANNEL = "6"             # Default channel
```

## Troubleshooting

**"No wireless interfaces found"**
- Check adapter is connected: `iwconfig`
- Verify drivers are loaded: `lsmod | grep wifi`

**"Failed to start AP"**
- Check adapter supports AP mode: `iw list | grep -A 10 "Supported interface modes"`
- Kill conflicting processes: `sudo airmon-ng check kill`

**"hostapd failed to start"**
- Verify adapter supports the channel
- Check for firmware issues: `dmesg | grep firmware`

**No clients connecting**
- Ensure target device is in range
- Verify AP is broadcasting: `sudo iwconfig wlan1`
- Check firewall rules aren't blocking

## Cleanup
Script automatically cleans up on exit (Ctrl+C):
- Stops hostapd and dnsmasq
- Removes config files
- Restarts NetworkManager
- Restores interface

Manual cleanup if needed:
```bash
sudo killall hostapd dnsmasq
sudo systemctl start NetworkManager
sudo airmon-ng stop wlan1mon
```

## ⚠️ LEGAL DISCLAIMER

**FOR AUTHORIZED SECURITY TESTING ONLY**

This tool creates rogue WiFi access points for penetration testing.

**Legal Use:**
- Written authorization from network owner
- Controlled lab environments
- Security research on owned equipment
- Authorized red team engagements
- Educational purposes in isolated VMs

**Illegal Activities:**
- Creating fake APs on public/private networks without permission
- Intercepting traffic without authorization
- Credential harvesting
- Man-in-the-middle attacks on unauthorized networks
- Jamming or disrupting legitimate networks

**Legal Consequences:**

Unauthorized use violates:
- Computer Fraud and Abuse Act (CFAA)
- Wiretap Act
- FCC regulations (interference)
- State and local cybercrime laws
- International telecommunications laws

Penalties include criminal prosecution, fines, and imprisonment.

**You must have:**
- Explicit written permission
- Defined scope of testing
- Legal documentation
- Informed consent

**The author assumes NO responsibility for illegal use or unauthorized testing.**

If you don't have written authorization, **DO NOT USE THIS TOOL.**

## Ethical Guidelines
- Always obtain written permission
- Test only in scope
- Document all activities
- Report findings responsibly
- Protect collected data
- Delete logs after testing

## Author
**Wsuits6**  
Wireless security research and penetration testing

---

**Use responsibly. Test ethically. Always get permission.**
