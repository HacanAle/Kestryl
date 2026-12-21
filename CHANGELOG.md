# Changelog

All notable changes to Kestryl are listed here. Versions follow [Semantic Versioning](https://semver.org).

## [1.9.5] - 2026-12-21

A full review of Kestryl: security holes closed, and blocks, limits and filters that keep working in every case.

### Security
- **HTTPS decryption no longer lets blocked programs out.** During a session every program that follows Windows' proxy setting connects through Kestryl, and Kestryl itself is never blocked, so a blocked program, Cut off, *Only one program online* and *Ask before connecting* did not apply to them. The proxy now applies them itself: a blocked program gets no connection, and in Ask mode the program is asked about.
- **A changed settings file can no longer steer Kestryl as administrator.** config.json lives in your user folder, where any program you run can edit it. A planted value could make Kestryl delete any trusted root certificate (an antivirus' or a company's) or change or delete any Windows Firewall rule. Kestryl now only ever removes its own certificate and changes its own rules.
- **Nothing hides in Kestryl's ad-blocking section of the hosts file.** The security check skipped that section, so a line such as `1.2.3.4 mybank.com` written inside it was never reported. Every line there that Kestryl did not write is checked now.
- **A program named like a call app is checked like any other.** A spy tool called `zoom.exe` or `chrome.exe` in Temp got only a quiet notice when it turned on the camera or microphone. Call and browser names count only in Program Files or Windows, or with a valid signature.
- **Ask before connecting checks updates.** A new version of an allowed program is let through only when it is validly signed, by the same publisher as the version allowed before; a look-alike folder name is asked about.
- **Passwords hidden in more places.** Peek hides mail logins (SMTP `AUTH LOGIN`/`AUTH PLAIN`, IMAP `LOGIN`); HTTPS decryption hides secrets in JSON cut off at the size limit, reads form uploads correctly and caps unpacked bodies.

### Fixed
- **Timed blocks always end.** A removal that failed (or ran without administrator rights) forgot the end time, so the block stayed for good. It is tried again every 5 minutes.
- **Data limits block when they say so.** Without administrator rights a limit said "blocked" when nothing was; a failed block was never tried again; raising a limit did not lift its block. Traffic to trusted, hidden destinations now counts towards Data use, and a wrong PC clock no longer starts a new period.
- **Website blocks.** An address update could put back a rule you had just removed; addresses from the hosts file (0.0.0.0, 127.0.0.1) and local network addresses were added to the block.
- **Ask before connecting and Only one program online.** One allowed program missing (being updated, or on a USB drive) broke the filters for all; a program whose block ended stayed held back; stopping *Only one program* when the filters failed left Kestryl thinking it was off.
- **Settings.** One unreadable value reset every setting, and a locked file was taken for a first run. The bad file is kept as config.bad.json and the rest is read. Saves of HTTPS decryption can no longer be overtaken by an older copy.
- **Signatures.** A program replaced by another file kept the old file's verdict; a failed or hung check stopped later ones.
- **Restart as administrator** waits for the old copy to quit, so it can no longer end with no Kestryl at all.
- **Ad blocking.** A section without its end line no longer deletes your own hosts lines; a failed write of your change is retried at once.
- **Alerts.** A note that turns into a warning pops up; no false "monitoring stopped" when quitting; no false "firewall rules deleted" after an unblock; camera alerts wait for the signature.
- **Devices.** With more than 2,000 devices the newest was dropped and alerted as new at every scan.
- **Other.** USB and encrypted drives mounted later get their drive letter; the same IBAN with or without spaces is no clipboard "swap"; Discord PTB and Canary count as Discord; the browser dashboard closes slow connections; kestryl.log is kept under 2 MB.
- **Window.** Dates older than a day sort correctly; the Trusted filter keeps its text; the program panel no longer shows the previous program's data.

### Changed
- **Less work while the window is closed to the tray.** The window stopped asking for new data every second and reading the firewall rules every 30 seconds (about 2,900 PowerShell runs a day) while hidden or minimized; it catches up as soon as it opens.

## [1.9.4] - 2026-12-01

A startup check that works as intended again, and less in kestryl.exe for antivirus to misread.

### Changed
- **Less for antivirus to misread in kestryl.exe.** Some scanners flagged 1.9.3 (generic and machine-learning detections). The published exe no longer contains the `--simulate` demo with its made-up malware (debug builds and `--features demo` still have it). The list of sites data thieves use and of Windows tools malware borrows moved into the compressed detection data. Ending a process and "Restart as administrator" now use Windows' own functions instead of `taskkill` and a PowerShell command. The browser dashboard's page is no longer stored a second time as plain text. The exe is about 230 KB smaller. On VirusTotal this did not change the remaining generic detections, which are being reported as false positives.

### Fixed
- **The startup check sees scripts loaded from AppData and Temp again.** Three detection patterns had been mistyped since 1.7.9 (in JSON, `\a`, `\t` and `\b` are a bell, a tab and a backspace, not a backslash), so they never matched: a Windows tool such as rundll32 loading a file from `\AppData\` or `\Temp\` at sign-in was rated "ok" instead of high risk, and a scheduled task running `iex` was not flagged. A test now catches such characters in the detection data.

## [1.9.3] - 2026-12-01

Ad blocking that can no longer take the internet down, and alerts that show what you already did.

### Fixed
- **Ad blocking warns before it can stop Windows' name lookups.** Windows reads the whole hosts file before it answers any name lookup, at every start and every change. With the bigger lists that took minutes (about 3 for 65,000 names), and with 140,000 names Windows' DNS Client stopped answering altogether: after a restart every program but Chrome had no internet. Only Peter Lowe's list (about 3,500 names) is on by default now, and **Use recommended** goes back to it. There is still no limit on names, but turning on any other list or your own asks first: it says the PC can lose internet for minutes or hang after a restart, and that slower PCs take longer. The page shows a red warning above 15,000 names.
- **Ad-blocking lists are updated only when you ask.** Every rewrite of the hosts file makes Windows read the whole file again, with no name lookups meanwhile (up to a minute with big lists), and the bigger lists change every day. Lists are now downloaded only when you turn blocking on, tick a list or click **Update lists now**. A note next to that button says how long the internet can stall (a few seconds with the recommended list, up to a minute with big lists) and when: after every restart, and right after each change on the page. Only a list whose first download failed is tried again by itself, never in the first 10 minutes after Kestryl starts. Windows' name cache is emptied only for changes you make.
- **Uninstall always removes the ad-blocking section.** When the hosts file was busy, uninstall gave up after 4 minutes and left it behind. It now waits a minute, then has the section removed at the next start of Windows, before anyone signs in.
- **An old Cut off is undone by the update.** If Windows Firewall still blocks every outgoing connection the way Cut off in 1.9.1 or earlier left it (all three profiles, set on this PC, not by Group Policy), the first start of 1.9.3 sets it back once and says so. A block you set yourself later is left alone.
- **Ask before connecting says it is on.** At every start with it on, an alert says programs not on the list are held back (its filters do not show in Windows Firewall). Turning it on or off, and *Only one program online*, are now written to the log.

### New
- **Alerts show what was done.** An alert whose program you blocked (from its pop-up, too), allowed, or trusted is greyed out with a **Blocked / Allowed / Trusted** tag, without its Block or Allow buttons. Remove the block and they come back.
- **Seen** on Status: next to **Review** in *Action needed*. It hides the row until something new happens there (another alert, another program); the tiles and the list below still show every check, and **Show again** brings hidden rows back.
- **Trusted** on the Blocking tab: every trusted program and destination, with **Untrust**.

## [1.9.2] - 2026-11-30

Bug fixes for smooth performance.

### Fixed
- **Cut off no longer outlives Kestryl or a restart.** It used to set Windows Firewall's default for outgoing connections to Block, which stayed on when Kestryl closed and through every restart, so a PC could come up with no internet and nothing on screen saying why. Cut off now uses a temporary Windows Filtering Platform session, like *Only one program online*: it ends with **Restore**, when Kestryl quits or crashes, or when the PC restarts, and it also closes open connections. If Kestryl finds Windows Firewall still set to block everything outgoing (left over from 1.9.1 or earlier), it says so at start and **Restore** sets it back.
- **Ask before connecting no longer holds back apps after they update.** Store apps, Claude, VS Code, Edge WebView and many more keep each version in its own folder, so every update looked like a new program and lost the internet until someone answered its pop-up (after a restart that installed updates, many at once). A new version of a program already allowed is let through from its next try.
- **Website blocks no longer take other sites down.** A blocked site's addresses are learned from DNS, and big services share addresses (content delivery networks, cloud front doors): a block of one Microsoft telemetry name grew to 164 addresses, some of them serving Windows Search, the Store and sign-in. An address Kestryl sees serving a site that is not blocked now leaves the block (with a note) and is never added again. The last address of a block always stays.
- **An ended "Only one program online" can no longer come back.** Filter changes are applied on their own threads; a slower, older one could put its plan back after a newer one, cutting the PC off again while Kestryl showed it as ended. Every change is numbered now, and an older one is dropped.

## [1.9.1] - 2026-11-30

### New
- **Ad and tracker blocking.** A new **Ad blocking** page: pick lists of ad, tracking and malware servers (OISD Small and Peter Lowe's list are recommended and on by default; EasyPrivacy, 1Hosts Lite, StevenBlack, HaGeZi Light and the AdGuard DNS filter are there to add), add your own list addresses, and always block or never block single names. Kestryl writes the names into a section of its own in Windows' hosts file, so they are blocked for every program and keep working while Kestryl is closed. Pause for 10 minutes or an hour, see what was blocked today and let a name through in one click. Names Windows, Microsoft Defender and Kestryl need are never written. Turning it off, or uninstalling Kestryl, removes the section; your own lines in the hosts file are never touched.
- **Ask before connecting** (Settings). When it is on, a program Kestryl has not seen online before is held back and a pop-up asks whether it may go online: **Allow** adds it to the list, **Block** makes a Windows Firewall rule. Programs already seen and everything in the Windows folder keep working. It works while Kestryl runs and can never leave the PC offline.
- **Only one program online** (Blocking tab, Advanced view). For 15 minutes, an hour, 4 hours or until you end it, only the program you choose (and optionally the programs in its folder) can use the network; everything else is cut off and its open connections are closed. A red bar with **End now** shows while it runs; it also ends when Kestryl quits or crashes.
- **Data use** page: internet data per program per month, or per billing period starting on the day your plan renews, for the last 13 periods. Set a limit per program or for all programs together: a note at 80 %, an alert at 100 %, and optionally a block that lifts by itself when the next period starts.
- **Devices** page: every phone, computer, TV, printer and smart device on your network, with names (from your router, Windows/NAS names, Bonjour/mDNS and UPnP), maker, model, the services it announces, and a guess of what it is. Rename devices, and get a note when a new device joins your network (also between scans, from Windows' own list of nearby devices).
- **Block profiles and blocks with an end.** Put blocks in profiles (like *Gaming* or *Public Wi-Fi*) and switch a profile on with one click; blocks in no profile always apply. Any block can end by itself after an hour, 8 hours, a day, 7 or 30 days.
- **Dashboard in a browser** (Settings): a read-only page on a port you choose, for this PC or (if you allow it) other devices on your network, behind a secret link. Nothing can be changed from it.
- **Programs to review once** now has **Trust**, **Seen** and **Mark all as seen**. Only programs in Temp or Downloads, or with a broken signature, keep the card orange; unsigned programs alone are a note. A program whose file changes comes back to the list.
- **Report an issue** button in Settings → Support Kestryl.
- **Frost and Frost light themes** (Settings → Theme): frosted-glass cards with soft glows behind them and a blurred menu: Frost on a deep night-blue sky with an icy blue accent, Frost light on a pale sky with milky white glass.
- **Sort any table** by clicking a column header (again for the other way): sizes, speeds, times, counts, addresses and names each sort as what they are, empty cells last, and the choice is kept. Places and Devices get a Sort menu.
- **The dashboard in a browser is a full overview now**: key numbers, traffic per hour today and for the last 14 days, the Windows security checks, where data went (countries and companies), programs online, alerts by level, data use, biggest senders, protection switches and all devices, with sorting and filters. Light or dark, also on a phone.
- **Places: filter and scroll** for the Countries and Companies lists. Type a country, company, site or program name; each list scrolls on its own.
- **Activity: Internet, Local network or Everything.** The old *Internet only* checkbox is now a switch like the one on Connections: list the programs that used the internet, those that talked to devices on your network (printer, NAS, phone, router), or all of them.
- **The demo shows every page.** `Kestryl.exe --simulate` now fills Data use, Devices and Ad blocking with made-up examples, and never scans your real network or touches the hosts file.

### Changed
- **More browsers are recognised**: Floorp, Pale Moon, Basilisk, SeaMonkey, Mullvad Browser, Naver Whale, Comodo Dragon, Iridium, Slimjet, Epic, Maxthon, Cent, 360, QQ, Sogou, UC, Supermium, Wavebox, DuckDuckGo, Avast/AVG/Norton/CCleaner Secure Browser and more; Yandex Browser and Cốc Cốc (both called browser.exe) in their own folders.
- **A browser's name alone no longer lets a program read browser passwords and cookies.** A program called chrome.exe that is unsigned or runs from Temp or Downloads gets the full alert, as a password stealer posing as a browser would.
- **Other antivirus programs are recognised** (Kaspersky, ESET, Bitdefender, Avast, AVG, Norton, McAfee, Malwarebytes, Sophos, Trend Micro, Avira and more): when signed by their maker and running from their own folder they are quiet like Microsoft Defender, their HTTPS-checking root certificate is a low note, and Kestryl no longer asks a switched-off Defender to scan (it checks the file's fingerprint only).
- The abuse.ch Auth-Key setting says it is a free key and recommended, with a link to get one.
- A ThreatFox download that breaks off is retried sooner.

### Fixed
- **Fewer antivirus false alarms.** VirusTotal showed two detections for the 1.9.1 test build (SentinelOne's machine-learning engine and Huorong "Backdoor/Meterpreter"). Nothing was wrong with what Kestryl does, but the exe carried text that reads like attack tools: the demo's made-up hidden PowerShell command, the words Kestryl looks for in suspicious start-up entries (download and decode commands), the names of the crypto-wallet addresses the clipboard guard knows, and a PowerShell script that added the Decrypt certificate to Windows' trusted roots. The word lists now live in the detection data that ships compressed inside the app (`ui/rules.json`), and the certificate is added and removed with Windows' own certificate functions instead of a script. A test keeps those words out of the program.
- **"A program that closed too fast to identify opened SSH, cloud or FTP login keys" for Docker.** Docker's helpers (and other developer tools) open `.docker\config.json` and quit within a fraction of a second. Windows reports file opens and program starts separately, each about once a second, so the start often came after the file open, and Kestryl judged the open before it knew the program's name. It now waits a few seconds for the start, recognises Docker's helper and stays quiet. A program whose start never shows up is still reported.
- **Open dashboard opened a folder instead of the browser.** Windows Explorer cannot take a link with `?k=` in it; the button now uses a link with the key in the path, which the dashboard accepts the same way.
- **Programs took long to get back online after "Only one program online".** Windows' own internet check was cut off too, so Windows decided there was no internet and kept saying so after the end. The check is now let through (only Windows' Network List service, only to its test address over plain HTTP), and the end message says how to reconnect an app right away.
- **Places: the sort menu and filter box sat on the card's top edge**, out of line with the list title. They are now centred on one line with even spacing, and line up with the list when they wrap.
- **Pages no longer jump to the top when they refresh.** Status, Blocking, Settings, History, Places, Connections and DNS kept their scroll position only partly: an open "Show all" list or help note collapsed for a moment, the page shrank and the scroll snapped up. Open lists, help notes, what you are typing and the scroll position of every list now stay as they are, and a page does not refresh while you select text in it.
- **Spacing at the bottom of some sections** (What Kestryl can and cannot see, Diagnostics, Decrypt step 1): the last line sat on the panel's edge.
- **One more case of "powershell.exe opened SSH, cloud or FTP login keys, started by Kestryl.exe".** The 1.8.6 fix missed it when the reused process id's old start record was still remembered; Kestryl now also watches programs exit, and an old start record is never used for a newer program.
- The Settings side menu marks the right section when you scroll to the bottom.
- **The window stayed empty** (menu only, no page would open): a typo in the "Ask before connecting" text stopped the whole page script.
- **Changing the day your data plan renews, and back, split the month in two** on the Data use page: the current period showed almost nothing and the rest sat in a second period with the same dates. A rebuilt period now replaces every period it overlaps.
- **Opening Kestryl from the tray could stay on the loading screen** until its taskbar button was clicked: Windows often shows the window without giving it focus, and the opening animation waited for focus. It now starts as soon as the window is on screen, and the window comes to the front.
- **A cleaner, more even layout**: every page has the same width and right edge (with or without a scroll bar), table text lines up with the cards around it, page titles are no longer repeated under the header, header descriptions are no longer cut off after a few words, Status tiles show their full names, the Connections table fits the window without scrolling sideways (encryption shows as a lock and TLS), Settings has a description like every page, and an unreadable list of nearby devices says so instead of showing a dash.
- **The side menu fits the window**: rows get smaller on short screens, so Settings and Collapse menu stay in view without scrolling.
- **Turning ad blocking off (or uninstalling) could leave the blocked names in the hosts file.** Windows' DNS Client reads the whole hosts file again whenever its folder changes, which takes minutes with a long list, and holds the file meanwhile. Every retry made a temporary file next to it, which started that over, so Kestryl never got through. Kestryl now leaves a busy file completely alone and writes it in one go as soon as it is free; the uninstaller waits up to about 4 minutes.
- **Files a program only tried to open are no longer listed as opened.** Windows reports a file open when a program asks for the file, before it knows whether the file is there. Kestryl took every request as an open, so a program looking for a folder that does not exist on this PC (for example `C:\Users\<someone else>\Pictures`) was shown as having opened files from it. Kestryl now waits for Windows' answer and lists only files that were really opened; a file that could not be found, or that the program was not allowed to open, is left out.

## [1.8.6] - 2026-11-25

### Fixed
- **False "opened SSH, cloud or FTP login keys" alerts that said *Started by Kestryl.exe*.** Windows reuses process ids. When a short-lived program (for example a Docker helper reading `.docker\config.json`) got the id of one of Kestryl's own finished PowerShell checks, its file open could be blamed on that old check and shown as High. Kestryl now notices that the old program was already gone and waits for the real one. A program that really reads a key file and quits right away is still reported.
- **"Possible DNS tunnelling" for names in the hosts file.** A large hosts blocklist (for example hundreds of `*.adobestats.io` lines) raised the alert whenever a program read the DNS cache. Windows answers hosts-file names itself and never sends them to a DNS server, so they now skip the tunnelling checks. Thanks to @Matteo842 (#9).
- **Programs listed as malware when Defender couldn't scan.** With another antivirus active, Microsoft Defender is off and its scanner fails, but it reports that with the same exit code as "threat found". A failed scan is now shown as an error, not as malware. Thanks to @Matteo842 (#8).

## [1.8.5] - 2026-11-25

### Fixed
- **The home country reset after a Windows restart.** If *Start with Windows* was turned on in another copy of Kestryl (a portable or self-built exe), the sign-in task kept starting that older copy even after a newer one was installed with the setup. The older copy didn't know the home country setting and saved it away, so Settings showed **From Windows** again after every restart. Two fixes:
  - The copy installed in *Program Files* now takes the sign-in task over the first time it runs as administrator. A copy outside *Program Files* never takes it from another one.
  - Kestryl now keeps settings it doesn't recognise in its config file instead of dropping them, so running an older or newer copy can't wipe another version's settings.

  If your home country was reset, pick it again once in Settings → Country and company data → **Home country**.

## [1.8.4] - 2026-11-25

### New
- **Pick your home country.** Settings → Country and company data → **Home country**. Places and "data leaving your country" compare against it. **From Windows** (the default) keeps using Windows' region setting as before; pick a country when that setting isn't where you live, for example on a PC set up abroad or with a region chosen only for the Store.

### Changed
- **The theme follows Windows by default.** New installs, and everyone who never picked a theme in Settings, now get light or dark to match Windows (Settings → Personalization → Colors), and the app switches along when Windows does. Why: an app that ignores the system's light/dark choice feels out of place. The Kestryl theme is still in Settings → Theme, and a theme you picked yourself is kept.
- The window no longer flashes the wrong colours while it opens: it starts in the theme it showed last time.

### Fixed
- **Fewer antivirus false alarms.** Some scanners on VirusTotal flagged the 1.8.3 setup as a backdoor (Huorong and Rising: "Meterpreter", Kaspersky: "Qhost"). Kestryl did nothing wrong, but two things in the program looked like a malware loader:
  - It started PowerShell with `-ExecutionPolicy Bypass -EncodedCommand` and a base64 loader, which is exactly how attack tools launch their scripts. Kestryl now hands its PowerShell checks over as plain text: no base64, no `-EncodedCommand`, no `-ExecutionPolicy Bypass` (none of it was needed; Windows' own modules load under every policy).
  - The program carried malware names as plain text (the suspicious-port notes, a mail-stealer note and the demo's made-up threats). These moved into the detection data that ships compressed inside the app (`ui/rules.json`), like the password-file list already did.
  
  Nothing changes in what Kestryl detects or how it looks. In our test on VirusTotal the setup went from 3 detections to 1 (Huorong).

## [1.8.3] - 2026-11-24

### Fixed
- Minor bug fixes in the UI.

## [1.8.2] - 2026-11-24

### Fixed
- **Settings fits the window.** The Known-safe services table no longer pushes the page sideways. In a narrower window the section menu moves to a row on top, and wide controls move under their label.
- **Page header in a narrow window.** The title is no longer covered by the Simple/Advanced switch, and Upload/Download are no longer cut off: the small traffic graph hides first, then "Limited mode"/"Full monitoring" shrinks to its coloured dot, and the header wraps onto a second line if it still doesn't fit.

## [1.8.1] - 2026-11-24

Coming from 1.8.0: install this version by hand once (Setup below). From now on Kestryl tells you about new versions and can install them itself.

### New
- **Update notifications.** Once a day Kestryl asks its GitHub releases page whether a newer version is out, and tells you with a pop-up and an alert (once per version). Settings → Updates shows what's new, has **Check now**, and can turn the daily check off.
- **Update now** installs a new version from inside Kestryl: it downloads the setup from GitHub, installs it only if it is signed with Kestryl's update key, and restarts. Releases that are not signed for this, and the portable exe, get a link to the download page instead.
- **Known-safe services.** Addresses of Google's, Microsoft 365's and Apple's own services (from the lists these companies publish) and Windows Update and Defender names are tagged on Connections, and alerts that only say a destination looks unusual (timer check-ins, bare IP addresses, uncommon ports) stay quiet for normal programs. Uploads, password-theft, email/FTP, file-sharing and known-malware alerts still fire, and unsigned programs, programs in Temp or Downloads, scripts and Windows tools are never quieted. Google Cloud customer ranges are left out. Settings → Known-safe services: switch it off, switch services off one by one, view every range, and test any address. Connections has **Hide known-safe**.

### Fixed
- Kestryl now tells you every time the camera turns on, also when it is a browser tab (Chrome, Edge, Firefox…), a call app or a Microsoft Store app. These used to be listed on Status but never popped up. A browser notice explains how to find the tab using it. Settings → Protection has "Camera turned on" (on) and "Microphone turned on" (off at first).
- Alerts: clicking an alert lower down the list no longer jumps the list back to the top.
- Threat lists: ThreatFox failed with "response too big for into_string" whenever a week of it was over 10 MB. Lists up to 256 MB are read now, with more time for slow connections.

## [1.8.0] - 2026-11-20

### Look and feel
- New setup wizard: Kestryl's icon on Setup.exe and its uninstaller instead of the generic installer icon, branded welcome, header and finish pages, current Windows controls and font, and the publisher and copyright in the file properties.
- Kestryl opens with a short animation of its logo. It plays once per start, the first time the window appears; a click skips it.
- The Kestryl theme is now the default for everyone, including existing users, until you pick another theme in Settings.
- Screenshots and the banner on GitHub show the Kestryl theme.

## [1.7.9] - 2026-11-20

The first public release.

### Monitoring
- Live upload and download per program, with destinations, countries and companies, publisher (Authenticode) and plain-words descriptions of about 250 common programs.
- Status page: one verdict for the PC, plus checks of Defender, firewall, root certificates, proxy, hosts file, DNS, Remote Desktop, shared folders, UAC, Windows Update, and every start-up place malware uses.
- Places: a world map of where each day's data went, from the offline DB-IP database.
- History for 30 days, DNS lookups, network adapters, devices, listening ports and incoming connections.
- While-you-were-away reports, clipboard guard, camera and microphone watch.
- Simple and Advanced views; Dark, Light, Kestryl and Follow-Windows themes.

### Detection
- More than 25 behavioural rules: password and document theft followed by uploads, stealer-style uploads, known malware servers (abuse.ch, C2IntelFeeds, Spamhaus DROP, Emerging Threats, optional ThreatFox), remote control, beaconing, DNS tunnelling, suspicious ports, Windows tools going online, new start-up entries, tampering with monitoring.
- Microsoft Defender second opinion on new unsigned programs (report only).

### Control
- One-click blocking of apps, IPs, sites and incoming ports through Windows Firewall; script lockdown; cut off internet.
- Analytics and telemetry switches for Windows, Edge, Office and Chrome, with exact undo.
- Peek (short packet capture of one connection) and password-protected HTTPS decryption of one program.

### Security
- Full security audit before release; nine issues fixed, one critical. See [SECURITY.md](https://github.com/HacanAle/Kestryl/blob/main/SECURITY.md#audit-of-v179).
- Setup installs per machine into Program Files.
- Releases are built by GitHub Actions with SHA-256 checksums and build provenance attestations.

[1.9.5]: https://github.com/HacanAle/Kestryl/releases/tag/v1.9.5
[1.9.4]: https://github.com/HacanAle/Kestryl/releases/tag/v1.9.4
[1.9.3]: https://github.com/HacanAle/Kestryl/releases/tag/v1.9.3
[1.9.2]: https://github.com/HacanAle/Kestryl/releases/tag/v1.9.2
[1.9.1]: https://github.com/HacanAle/Kestryl/releases/tag/v1.9.1
[1.8.6]: https://github.com/HacanAle/Kestryl/releases/tag/v1.8.6
[1.8.5]: https://github.com/HacanAle/Kestryl/releases/tag/v1.8.5
[1.8.4]: https://github.com/HacanAle/Kestryl/releases/tag/v1.8.4
[1.8.3]: https://github.com/HacanAle/Kestryl/releases/tag/v1.8.3
[1.8.2]: https://github.com/HacanAle/Kestryl/releases/tag/v1.8.2
[1.8.1]: https://github.com/HacanAle/Kestryl/releases/tag/v1.8.1
[1.8.0]: https://github.com/HacanAle/Kestryl/releases/tag/v1.8.0
[1.7.9]: https://github.com/HacanAle/Kestryl/releases/tag/v1.7.9
