# ConnWatch Network 3.1 validation

Developed by ZakirUllah

Local Linux verification uses Python 3.12, Qt/PySide6-Essentials 6.8.3 and Bleak 3.1.0. All 181 local controlled tests passed. The complete test output is in `test-results-3.1.txt`. Tests cover private-scope boundaries, fixed Nmap arguments, XML size/DTD/encoding restrictions, candidate advisory ranges, offline NVD parsing/matching, router-event validation, duplicate handling, sampled response windows, GUI opt-ins, new pages and nearby parsers. BLE operation is mocked; no actual neighboring devices or radios are scanned. Existing workstation and network regression tests are retained.

The startup self-check initializes the database and native Qt window and exits with zero scan probes. New workspace schemas are additive. Actual radio reception, Nmap service probing against physical devices, router-log authenticity and interactive Windows installation are not established by these tests.

The GitHub release workflow separately tests the application on Windows and checks imports/startup using the exact bundled Windows package. Its outcome must be checked in Actions before claiming a successful release. The executable remains unsigned.

## Verified release run — 22 December 2026

Run: https://github.com/HaxorAdmin/project/actions/runs/51072818639

- Linux controlled regression suite: 181 tests passed.
- Windows controlled regression suite: 181 tests passed.
- Windows native launcher/setup build: passed.
- Actual bundled Windows runtime: Bleak, WinRT Bluetooth advertisement and main GUI imports passed.
- Actual bundled Windows GUI/database self-check: passed, version 3.1.0, zero scan probes.
- Installer, portable ZIP, Kali/source ZIP and checksum manifest uploaded successfully.

Release: https://github.com/HaxorAdmin/project/releases/tag/v3.1.0

These checks do not establish physical-device scanning, actual Bluetooth reception, every network adapter or interactive installation acceptance. Packages remain unsigned. The published packages correspond to the release tag; this record adds the completed CI outcome afterward.
