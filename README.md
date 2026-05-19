# Process & Service Trust Security Visualizer

A Python desktop application that snapshots active processes and services, then organizes them into a simple trust review workflow. The tool compares live system activity against a local baseline of common Windows items and lets the user build a persistent list of reviewed, trusted entries.

This is not an antivirus replacement. It is an endpoint security visibility tool designed to make background activity easier to inspect, document, and explain.

## Features

- Live process and service inventory
- Red, yellow, and green trust review workflow
- Local JSON baseline files for common Windows processes and services
- Persistent user trust store
- Tkinter desktop interface
- Clipboard copy for selected item details
- Browser based security lookup support
- CSV export for snapshot reporting
- SHA 256 hashing for accessible process executables

## Trust Logic

- Red: Unknown to the local baseline and not yet trusted
- Yellow: Known baseline item, but not personally reviewed
- Green: Reviewed and trusted by the user

## Run

Install Python 3, then run:

```powershell
py -3 -m pip install -r requirements.txt
py -3 app.py
```

Windows users can also double click:

```text
Launch App.bat
```


## Smarter online lookup

The Search Online button opens a browser based lookup for the selected process or service. If a SHA 256 hash has been computed, the app searches VirusTotal by hash. If no hash is available, it opens a broader web search using the item name, path, and security related keywords.
