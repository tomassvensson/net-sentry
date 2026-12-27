# Net Sentry for Android 0.14

An independent Kotlin and Jetpack Compose app for Android 16 and newer (phones on older versions cannot install it or update to it). It does not need a Net Sentry server or account. Android network permissions allow local Bonjour discovery and access to the configured gateway. The app does not upload readings.

## On the phone

Install the debug APK on your test phone. To keep saved sightings, install 0.14 over the previous version using the same signing key. Uninstalling clears local data.

Each scanner remembers its search, filters and scroll position when you change tabs. Demo results stay separate. Use **Search and filters** to return to the controls from a long list, or **Reset filters** to see all results.

- Choose **Wi-Fi** and **Scan Wi-Fi**. Allow precise location while using the app and turn on Location. Android may limit scan frequency. Net Sentry only adds results timestamped during the scan. Each address represents a Wi-Fi access point (BSSID). Client stations and raw monitor-mode frames are outside the scope of this scanner.
- Choose **BLE** to listen for advertisements for 15 seconds. It uses the Nearby devices permission. BLE does not require pairing. Some beacons may be filtered. A rotating address can create several rows for one physical device.
- **BT** starts a separate Bluetooth inquiry only when you tap Scan. Targets usually need to be discoverable. This can temporarily affect Bluetooth audio. Device classes and signal strength depend on what Android reports.
- **Network** opens first. **Scan my network** pings the addresses of a private IPv4 Wi-Fi or Ethernet network (at most the phone's /24, one echo request each) and collects the gateway and 15 seconds' worth of Bonjour (mDNS/DNS-SD) announcements for IPP/IPPS, AirPlay, Cast, SMB, HTTP/HTTPS, RAOP, HomeKit and workstations. Tap **Replied** to isolate ping replies. When ping cannot run, for example with a VPN, only announced services are listed and the app says so. **Advanced** offers discovery without pinging. Only scan networks you own or have permission to scan.
- LAN sightings count once per IP per scan. Several services can share a row. One device may have multiple addresses. Names and stars follow the address, even when you change networks or an address is reassigned.
- Wi-Fi includes channel width. BLE includes advertised service identifiers, connectability and transmit power when available. A company label identifies the advertisement format and may differ from the hardware brand.
- Tap any result to see first and last sightings, total samples and signal range. For radio readings with signal data, the bar maps −100 to −30 dBm. The line shows the latest 32 samples, oldest first, equally spaced by sample number. Higher values are stronger. A saved row can be offline.
- Search by name, address or radio details. Sort by signal, last sighting, name or sample count. Filter by favorites or sightings in the last five minutes. A recent sighting does not establish a connection.
- Tap the star to mark a favorite. Expand a row to give it a local name. Both are saved per radio and address. Demo edits disappear when you leave the demo.
- Wi-Fi results include the band, channel and security type when available. Security labels are inferred from advertised capabilities.
- **Try demo** uses generated readings. **Exit demo** returns to the saved list. The demo never starts a scan or writes readings to the database.

## Guidance, languages and backup

Each tab states what it cannot see. When a scan returns nothing, a card says why and offers the fix, such as turning on Location or opening the Wi-Fi settings. The app explains a permission before Android asks for it. Expert tools and technical details are under **Advanced**.

The app is available in English, German and French. It follows the phone's language, which Android settings can override for this app. It also follows the system's light or dark theme. Messages from Android itself and the text saved by device diagnostics are not retranslated.

**Advanced → Export backup** writes every inventory to a JSON file you choose. **Restore backup** merges such a file: newer readings win, and local names and favorites are kept. Each inventory restores in one transaction. If a later inventory fails, earlier completed inventories remain available. Duplicate addresses within the same inventory and radio are rejected before restore. The file contains device addresses and names, so keep it private.

## New devices, sharing and tools

A device on the **Network** tab is marked **Not marked as yours** until you mark it as known, one at a time or with **Mark all as known** under **Advanced**. The **Not known** filter shows only those.

**Advanced → Alert me about new devices** checks about every 15 minutes and notifies you of addresses and host names not seen before. It is off by default. It only checks the network you were connected to when you switched it on, recognised by its subnet, gateway, DNS servers and domain. The first check records what is there. It uses ping only, so devices that ignore ping are not reported. Android may delay checks, and a changed IP address without a host name looks like a new device.

**Share list (CSV)** shares the entries currently shown. **Open router sign-in page** opens the gateway in your browser. **Internet speed test** transfers up to 30 MB with speed.cloudflare.com after you start it; Cloudflare sees your public IP address. Add the **Scan network** tile to Android's quick settings to start a scan from there.

## Reporting problems

After a crash or freeze, the next start offers a report. **Advanced → Report a problem** opens the same report at any time. Empty or unexpected results also offer it as **Didn’t find what you were looking for?**, naming that result. It holds the app and Android version, the phone model, your description and the error, with IP and MAC addresses removed. Nothing is sent until you pick where to share it.

## Diagnostics

The header shows the running version. Updates displays Android’s last installation time, the last check and up to six observed installations starting with this release. Downloading an APK does not count as installation.

Open **Advanced**, then the Network button, to switch named local inventories manually. Default retains earlier data. On Wi-Fi this panel charts channels seen in five minutes. On LAN it lists possible cameras and offers DNS and IPv4 traceroute. Traceroute depends on the system ping command and intermediate devices may not respond.

Expand a saved LAN device and choose Device diagnostics on a network you manage. It offers continuous ping, DNS, NetBIOS, SSDP, read-only SNMP v2c, Wake-on-LAN and TCP connection checks on 13 common ports. Community strings are sent unencrypted and are not saved. Wake requires a known MAC and support from the target. Router and camera findings are clues from observations, not proof of exposure or a complete camera inventory.

On desktop open Network tools. The collector already supports separate database URLs. For a named SQLite inventory set NET_SENTRY_INVENTORY to a short name before launching the collector. Clear it to return to the original database. This selects a separate database on startup and does not change the live service or its network.

## Identifying devices

After updating, run **Scan my network** again. The phone asks the system resolver for hostnames of responding IPs and combines them with Bonjour names, advertised manufacturer and MAC fields, service types and gateway information. Only echo replies count toward the ping result. Tap a row for the identity details. Search also matches vendor, category, hostname and MAC.

The Android build uses the desktop category patterns and IEEE prefix table locally. Categories are estimates. Locally administered addresses do not identify a vendor. BLE company data describes the advertising format and a BLE address can change. Generic ping replies contain no MAC or name. If no name is available, the app uses the address with any available vendor or category. The app does not fetch private records from the desktop or read router credentials.

## Standalone storage

The scanner stops when the activity leaves the foreground. Each finished or stopped scan saves changed addresses in an app-private SQLite database. The database worker serializes writes and clears. No history is uploaded. Automatic Android backup and direct device transfer exclude app data. Use the explicit export to move inventories. Saved addresses remain until you clear that radio's history or remove the app. **Clear** requires confirmation and leaves the other radio untouched.

## Wireless updates

The dashboard serves the file `android/NetSentry.apk` relative to the collector working directory. For the installed Windows task, place the verified, signed build here in the source checkout as `android/NetSentry.apk` and run `./android/publish-windows.ps1` from the repository root in an elevated PowerShell. This updates the installed copy without restarting the scanner. The dashboard does not fetch releases from GitHub.

Open **Android APK** in the dashboard on the collector computer. Choose **Create QR code** and scan it on your phone on the same trusted LAN. The temporary HTTP link serves only the APK on TCP 8785. Each code expires after 30 minutes or when replaced. Choose **Stop QR link** to revoke it immediately. Keep the dashboard on loopback. Restrict any firewall exception to the collector runtime and your private subnet.

## In-app updates

Use the QR download to install the app once if the app has no update checker. On the dashboard computer, open **Android APK** and select **Enable updates**. While enabled, anyone on the allowed LAN can download the APK and its SHA-256 checksum over HTTP on port 8785. This setting persists across service restarts. Stop the QR link and disable updates separately.

For a personal debug build, set `netSentry.updateHost` in the ignored `android/local.properties` to the collector’s private IPv4 address. The debug APK contains this address, so keep that APK private. Release builds and checkouts without this setting have no embedded server. An explicit phone setting, including **Forget dashboard**, overrides the build default.

To configure the phone manually, choose **Updates**, enter the IPv4 address shown on the dashboard and tap **Save & check**. The app checks on launch and when you tap that button. It only contacts a private address on the same connected subnet and skips VPN connections. If the computer's IP changes, save the new address. **Forget dashboard** disables launch checks.

A changed checksum triggers a download to private cache. The app checks the package ID, signing certificate and version before offering **Install**. Android may ask you to allow Net Sentry as an install source. Return to the app, tap **Install** again and confirm the system prompt. The phone needs no GitHub credentials. The feed follows the locally published APK.

## Build and test

The build needs Python 3 on PATH (or set PYTHON to the executable) to generate the offline identification asset from ../src/categorizer.py and ../src/data/oui.csv. Open this directory in Android Studio or use the Gradle wrapper with JDK 21 and Android SDK 36. Set ANDROID_HOME or the sdk.dir property in local.properties. Run from this directory on Windows.

    .\gradlew.bat testDebugUnitTest assembleDebug

On macOS or Linux use sh gradlew testDebugUnitTest assembleDebug. The APK is under build/outputs/apk/debug. Use the same debug key when updating an existing installation. NET_SENTRY_DEBUG_KEY can point to an existing standard Android debug keystore. Keep signing keys outside the repository.

The tests include screen tests in all three languages and database upgrades from older releases, run on the computer with Robolectric. For a hardware smoke test, scan each radio, expand a row, close and reopen the app, and verify that the readings remain. Switch into and out of demo mode and check that the results are unchanged. Test clearing a radio only with disposable data.
