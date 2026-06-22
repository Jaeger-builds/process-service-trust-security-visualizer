# Process & Service Trust Security Visualizer

A local Python desktop tool that helps users inspect active processes and services, review what is running, and build a trusted system inventory.

![Processes and services scan](demonstration/Sample%20Screenshot%20Processes%20and%20Services%20Scan.jpg)

Modern Windows systems can run hundreds of background processes and services at once. This application makes that activity easier to understand by organizing each item into a clear red, yellow, or green trust workflow.

[Watch the demonstration video](demonstration/Trust%20Visualizer%20Demonstration%20Video.mp4)

## Built for Process and Service Review

The app takes a live snapshot of active processes and services, then compares them against local JSON baseline files. Known baseline items appear yellow, unknown items appear red, and user-reviewed items can be marked trusted which will then appear green.

![Red yellow green color coding](demonstration/Sample%20Screenshot%20Red%20Yellow%20Green%20Color%20Code.jpg)

## Local Trust Tracking

When a user trusts a process or service, that decision is saved locally. This allows the user to gradually turn a noisy system snapshot into a reviewed trust inventory without relying on cloud storage or external accounts.

![Trusted processes](demonstration/Sample%20Screenshot%20Trusted%20Processes.jpg)

## Quick Security Lookup

Unknown items can be copied or searched online from inside the app. If a SHA 256 hash is available, the search can use that stronger identifier. If not, the app opens a broader browser search using the process or service name, path, and security related keywords.

![Quick online search](demonstration/Sample%20Screenshot%20Processes%20and%20Services%20Quick%20Online%20Search.jpg)

## Designed for Endpoint Visibility

The goal is not to replace security software. The goal is to make background system activity more legible. Users can review running items, inspect paths, check explanations, export snapshots, and decide what belongs on their machine.

## Features

* Scans active processes and Windows services
* Uses red, yellow, and green trust color coding
* Compares items against local baseline JSON files
* Saves trusted process and service decisions locally
* Supports clipboard copying for selected item details
* Opens browser based security searches
* Computes SHA 256 hashes for accessible process executables
* Exports scan results to CSV
* Uses a simple Tkinter desktop interface

## Tech Stack

Python, Tkinter, psutil, JSON, CSV, SHA 256 hashing, browser based lookup workflow

## Run

```bash
pip install -r requirements.txt
python app.py