# Official [Cyber Range](http://joshmadakor.tech/cyber-range) Project

<img width="400" src="https://github.com/user-attachments/assets/44bac428-01bb-4fe9-9d85-96cba7698bee" alt="Tor Logo with the onion and a crosshair on it"/>

# Threat Hunt Report: Unauthorized TOR Usage
- [Scenario Creation](https://github.com/sobaanazam/Threat-Hunting-Scenario-Tor-Browser-Usage-/blob/main/Threat_Hunt_Event_(TOR%20Usage).md)

## Platforms and Languages Leveraged
- Windows 10 Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)
- Tor Browser

##  Scenario

Management suspects that some employees may be using TOR browsers to bypass network security controls because recent network logs show unusual encrypted traffic patterns and connections to known TOR entry nodes. Additionally, there have been anonymous reports of employees discussing ways to access restricted sites during work hours. The goal is to detect any TOR usage and analyze related security incidents to mitigate potential risks. If any use of TOR is found, notify management.

### High-Level TOR-Related IoC Discovery Plan

- **Check `DeviceFileEvents`** for any `tor(.exe)` or `firefox(.exe)` file events.
- **Check `DeviceProcessEvents`** for any signs of installation or usage.
- **Check `DeviceNetworkEvents`** for any signs of outgoing connections over known TOR ports.

---

## Steps Taken

### 1. Searched the `DeviceFileEvents` Table

Searched for any file that had the string "tor" in it and discovered what looks like the user "sa" downloaded a TOR installer, did something that resulted in many TOR-related files being copied to the desktop, and the creation of a file called `tor-shopping-list.txt` on the desktop at `2026-02-11T17:48:14.8244784Z`. These events began at `2026-02-11T17:32:02.1151284Z`.

**Query used to locate events:**

```kql
DeviceFileEvents
| where FileName contains "tor"
| where DeviceName == "sa-mde-vm"
| where InitiatingProcessAccountName == "sa"
| where Timestamp >= datetime(2026-02-11T17:32:02.1151284Z)
| order by Timestamp desc
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
```
<img width="1050" height="339" alt="Screenshot 2026-02-11 at 1 04 40 PM" src="https://github.com/user-attachments/assets/d84d1ad3-568f-4c57-8f0c-e55330523c10" />


---

### 2. Searched the `DeviceProcessEvents` Table

Searched for any `ProcessCommandLine` that contained the string "tor-browser-windows-x86_64-portable-15.0.5.exe". Based on the logs returned, at `2026-02-11T17:35:05.0388477Z`, an employee on the "sa-mde-vm" device ran the file `tor-browser-windows-x86_64-portable-15.0.5.exe` from their Downloads folder, using a command that triggered a silent installation.

**Query used to locate event:**

```kql

DeviceProcessEvents
| where DeviceName == "sa-mde-vm"
| where ProcessCommandLine contains "tor-browser-windows-x86_64-portable-15.0.5.exe"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine

```
<img width="1219" height="204" alt="Screenshot 2026-02-11 at 1 07 02 PM" src="https://github.com/user-attachments/assets/a3c16379-3a67-4525-8bc1-83481916f5f4" />


---

### 3. Searched the `DeviceProcessEvents` Table for TOR Browser Execution

Searched for any indication that user "sa" actually opened the TOR browser. There was evidence that they did open it at `2026-02-11T17:35:38.7901136Z`. There were several other instances of `firefox.exe` (TOR) as well as `tor.exe` spawned afterwards.

**Query used to locate events:**

```kql
DeviceProcessEvents
| where DeviceName == "sa-mde-vm"
| where FileName has_any ("tor.exe","firefox.exe","tor-browser.exe")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
| order by Timestamp desc
```
<img width="1000" height="700" alt="Screenshot 2026-02-11 at 1 08 38 PM" src="https://github.com/user-attachments/assets/58f0b4df-a1f6-44e0-8b7b-637fea76604b" />

---

### 4. Searched the `DeviceNetworkEvents` Table for TOR Network Connections

Searched for any indication the TOR browser was used to establish a connection using any of the known TOR ports. At `2026-02-11T17:36:57.8181962Z`, an employee on the "sa-mde-vm" device successfully established a connection to the remote IP address `216.197.207.48` on port `9001`. The connection was initiated by the process `tor.exe`, located in the folder `c:\users\sa\desktop\tor browser\browser\torbrowser\tor\tor.exe`. 

**Query used to locate events:**

```kql
DeviceNetworkEvents
| where DeviceName == "sa-mde-vm"
| where InitiatingProcessAccountName != "system"
| where InitiatingProcessFileName in ("tor.exe", "firefox.exe")
| where RemotePort in ("9001", "9030", "9040", "9050", "9051", "9150", "443", "80")
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Timestamp desc
```
<img width="1126" height="279" alt="Screenshot 2026-02-11 at 1 12 28 PM" src="https://github.com/user-attachments/assets/c46ebcc8-fa8c-45c7-95b3-d36f38a44867" />


---

## Chronological Event Timeline 

### 1. File Download - TOR Installer

- **Timestamp:** `2026-02-11T11:32:02Z`
- **Event:** The user "sa" renamed a file named `tor-browser-windows-x86_64-portable-15.0.5.exe` in the Downloads folder, indicating the TOR installer had been downloaded and staged for execution.
- **Action:** File rename detected.
- **File Path:** `C:\Users\sa\Downloads\tor-browser-windows-x86_64-portable-15.0.5.exe`

### 2. Process Execution - TOR Browser Installation

- **Timestamp:** `2026-02-11T11:35:05Z`
- **Event:** The user "sa" executed the file `tor-browser-windows-x86_64-portable-15.0.5.exe`, initiating extraction and installation of the TOR Browser.
- **Action:** Process creation detected.
- **Command:** `tor-browser-windows-x86_64-portable-15.0.5.exe`
- **File Path:** `C:\Users\sa\Downloads\tor-browser-windows-x86_64-portable-15.0.5.exe`

### 3. Process Execution - TOR Browser Launch

- **Timestamp:** `2026-02-11T11:42:38Z`
- **Event:** User "sa" opened the TOR browser. Subsequent processes associated with TOR browser, such as `firefox.exe`, `tor.exe`, and `tor-browser.exe`, were created, indicating that the browser launched successfully.
- **Action:** Process creation of TOR browser-related executables detected.
- **File Path:** `C:\Users\sa\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`

### 4. Network Connection - TOR Network

- **Timestamp:** `2026-02-11T11:42:43Z`
- **Event:** A network connection to IP `78.138.98.42` on port `9001` by user "sa" was established using `tor.exe`, confirming TOR browser network activity.
- **Action:** Connection success.
- **Process:** `tor.exe`
- **File Path:** `c:\users\sa\desktop\tor browser\browser\torbrowser\tor\tor.exe`

### 5. Additional Network Connections - TOR Browser Activity

- **Timestamps:**
  - `2026-02-11T11:42:44Z` - Connected to `93.99.105.20` on port `9001`.
- **Event:** Additional TOR relay connections were established, indicating ongoing activity by user "sa" through the TOR browser.
- **Action:** Successful outbound relay connection detected.

### 6. File Creation - TOR Shopping List

- **Timestamp:** `2026-02-11T11:48:14Z`
- **Event:** The user "sa" created a file named `tor-shopping-list.txt` on the desktop, and a corresponding `.lnk` file appeared in the Recent items directory, indicating the file was accessed.
- **Action:** File creation detected.
- **File Path:** `C:\Users\sa\Desktop\tor-shopping-list.txt`

---

## Summary

On February 11, 2026, user “sa” intentionally downloaded, executed, and used the TOR Browser on device sa-mde-vm. The activity began with the staging of the TOR installer in the Downloads folder, followed by execution of the portable installer. The TOR Browser was successfully extracted to the desktop and launched, spawning associated processes including tor.exe and firefox.exe. Shortly after initialization, the device established successful outbound connections to known TOR relay nodes over port 9001, confirming active participation in the TOR network. During or shortly after the TOR session, the user created and accessed a file named tor-shopping-list.txt on the desktop. The sequence of events clearly demonstrates deliberate installation and operational use of the TOR Browser on the system.

---

## Response Taken

TOR usage was confirmed on the endpoint `sa-mde-vm` by the user `sa`. The device was isolated, and the user's direct manager was notified.

## Recommendations

- **Block known TOR ports and relay/exit node IPs** (e.g., 9001, 9030, 9040, 9050, 9150) at the network firewall or proxy level to prevent outbound TOR connections.
- **Alert on TOR-related process and file activity** in the EDR — flag execution of `tor.exe`, `firefox.exe` spawned from non-standard paths, or known TOR installer filenames — to catch future attempts at install time rather than after active use.
- **Restrict local administrator rights** for standard users to prevent silent installation of unauthorized software.
- **Implement application allowlisting** to block execution of unapproved browsers or executables from user-writable directories like Downloads or Desktop.
- **Reinforce acceptable use policy training**, specifically covering anonymization tools and attempts to bypass network security controls.

---
