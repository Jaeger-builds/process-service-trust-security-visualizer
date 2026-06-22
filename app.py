"""
Process & Service Trust Security Visualizer
Python endpoint security visibility application

Purpose:
    Take a snapshot of running processes and Windows services, then classify each item:
    - RED: unknown to the starting baseline and not yet trusted by the user
    - YELLOW: known in the starting Windows baseline, but not personally approved yet
    - GREEN: trusted by the user and stored in the local trust database

This is not an antivirus replacement. It is an audit/visibility tool that helps a user
turn an opaque process and service list into a reviewed trust inventory.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    import psutil
except ImportError:
    psutil = None


APP_NAME = "Process & Service Trust Security Visualizer"

THEME = {
    "sidebar": "#2b2a33",
    "workspace": "#1f1e25",
    "grid": "#302f38",
    "text": "#f3f1ec",
    "muted": "#a7a3ae",
    "border": "#34333c",
    "card": "#2b2a33",
    "hover": "#36343e",
    "selected": "#41404a",
    "primary": "#16151b",
}

FONT_TEXT = ("Segoe UI", 9)
FONT_TITLE = ("Segoe UI Semibold", 12)
FONT_SECTION = ("Segoe UI Semibold", 8)
FONT_TABLE = ("Segoe UI", 9)

def app_root() -> Path:
    """Return the directory used for app data when running as a script or packaged application."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


ROOT_DIR = app_root()
DATA_DIR = ROOT_DIR / "data"
TRUST_STORE = DATA_DIR / "user_trust_store.json"
PROCESS_BASELINE = DATA_DIR / "Windows Processes Baseline.json"
SERVICE_BASELINE = DATA_DIR / "Windows Services Baseline.json"


@dataclass
class InventoryItem:
    item_type: str                 # "process" or "service"
    name: str
    identifier: str
    status: str
    pid: str = ""
    username: str = ""
    exe: str = ""
    cmdline: str = ""
    start_type: str = ""
    display_name: str = ""
    description: str = ""
    explanation: str = ""
    color: str = "red"             # "red", "yellow", "green"
    trust_reason: str = ""
    sha256: str = ""

    def searchable_text(self) -> str:
        parts = [
            self.item_type,
            self.name,
            self.identifier,
            self.display_name,
            self.status,
            self.exe,
            self.cmdline,
            self.description,
            self.explanation,
            self.sha256,
        ]
        return " ".join([p for p in parts if p]).lower()


class TrustDatabase:
    def __init__(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.process_baseline = self._load_json(PROCESS_BASELINE, {})
        self.service_baseline = self._load_json(SERVICE_BASELINE, {})
        self.trust_store = self._load_json(TRUST_STORE, {"processes": {}, "services": {}})

        if "processes" not in self.trust_store:
            self.trust_store["processes"] = {}
        if "services" not in self.trust_store:
            self.trust_store["services"] = {}

    @staticmethod
    def _load_json(path: Path, default):
        try:
            if path.exists():
                return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
        return default

    def save(self) -> None:
        TRUST_STORE.write_text(json.dumps(self.trust_store, indent=2), encoding="utf-8")

    @staticmethod
    def normalize_process_name(name: str) -> str:
        return (name or "").strip().lower()

    @staticmethod
    def normalize_service_name(name: str) -> str:
        return (name or "").strip()

    @staticmethod
    def normalize_path(path: str) -> str:
        return (path or "").strip().lower()

    def process_key(self, item: InventoryItem) -> str:
        name = self.normalize_process_name(item.name)
        exe = self.normalize_path(item.exe)
        # Pair name with executable path where available. This prevents blindly trusting
        # every process that happens to share a common name.
        return f"{name}|{exe}" if exe else name

    def service_key(self, item: InventoryItem) -> str:
        return self.normalize_service_name(item.name)

    def get_key(self, item: InventoryItem) -> str:
        if item.item_type == "process":
            return self.process_key(item)
        return self.service_key(item)

    def is_trusted(self, item: InventoryItem) -> Tuple[bool, str]:
        if item.item_type == "process":
            key = self.process_key(item)
            entry = self.trust_store["processes"].get(key)
            if entry:
                return True, entry.get("reason", "")
            # Compatibility fallback: trust by process name only if the exact stored key exists.
            entry = self.trust_store["processes"].get(self.normalize_process_name(item.name))
            if entry:
                return True, entry.get("reason", "")
            return False, ""

        key = self.service_key(item)
        entry = self.trust_store["services"].get(key)
        if entry:
            return True, entry.get("reason", "")
        return False, ""

    def baseline_explanation(self, item: InventoryItem) -> str:
        if item.item_type == "process":
            return self.process_baseline.get(self.normalize_process_name(item.name), "")
        return self.service_baseline.get(self.normalize_service_name(item.name), "")

    def is_baseline_known(self, item: InventoryItem) -> bool:
        return bool(self.baseline_explanation(item))

    def classify(self, item: InventoryItem) -> InventoryItem:
        trusted, reason = self.is_trusted(item)
        baseline = self.baseline_explanation(item)

        if trusted:
            item.color = "green"
            item.trust_reason = reason or "User trusted this item."
            if not item.explanation:
                item.explanation = baseline or "User-approved item."
        elif baseline:
            item.color = "yellow"
            item.explanation = baseline
        else:
            item.color = "red"
            item.explanation = "Unknown to the local baseline. Review before trusting."
        return item

    def trust_item(self, item: InventoryItem, reason: str = "") -> None:
        entry = {
            "name": item.name,
            "identifier": item.identifier,
            "exe": item.exe,
            "trusted_at": datetime.now().isoformat(timespec="seconds"),
            "reason": reason or "Reviewed and trusted by user.",
        }
        if item.item_type == "process":
            self.trust_store["processes"][self.process_key(item)] = entry
        else:
            self.trust_store["services"][self.service_key(item)] = entry
        self.save()

    def untrust_item(self, item: InventoryItem) -> None:
        if item.item_type == "process":
            keys = [
                self.process_key(item),
                self.normalize_process_name(item.name),
            ]
            for key in keys:
                self.trust_store["processes"].pop(key, None)
        else:
            self.trust_store["services"].pop(self.service_key(item), None)
        self.save()


class SystemSnapshot:
    def __init__(self, trust_db: TrustDatabase) -> None:
        self.trust_db = trust_db

    def collect(self) -> List[InventoryItem]:
        if psutil is None:
            raise RuntimeError(
                "The psutil package is not installed. Install it with: pip install -r requirements.txt"
            )

        items: List[InventoryItem] = []
        items.extend(self._collect_processes())
        items.extend(self._collect_services())
        return [self.trust_db.classify(item) for item in items]

    def _collect_processes(self) -> List[InventoryItem]:
        results: List[InventoryItem] = []
        attrs = ["pid", "name", "exe", "username", "status", "create_time", "cmdline"]

        for proc in psutil.process_iter(attrs=attrs):
            try:
                info = proc.info
                name = info.get("name") or f"PID {info.get('pid')}"
                exe = info.get("exe") or ""
                cmdline_list = info.get("cmdline") or []
                cmdline = " ".join(cmdline_list) if isinstance(cmdline_list, list) else str(cmdline_list)
                username = info.get("username") or ""
                status = info.get("status") or ""
                pid = str(info.get("pid") or "")

                item = InventoryItem(
                    item_type="process",
                    name=name,
                    identifier=exe or pid,
                    pid=pid,
                    username=username,
                    exe=exe,
                    cmdline=cmdline,
                    status=status,
                )
                results.append(item)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                continue

        results.sort(key=lambda x: (x.color, x.name.lower(), x.pid))
        return results

    def _collect_services(self) -> List[InventoryItem]:
        results: List[InventoryItem] = []

        if platform.system().lower() != "windows":
            return results

        try:
            for svc in psutil.win_service_iter():
                try:
                    info = svc.as_dict()
                    item = InventoryItem(
                        item_type="service",
                        name=info.get("name") or "",
                        identifier=info.get("name") or "",
                        display_name=info.get("display_name") or "",
                        description=info.get("description") or "",
                        status=info.get("status") or "",
                        start_type=info.get("start_type") or "",
                        pid=str(info.get("pid") or ""),
                    )
                    results.append(item)
                except Exception:
                    continue
        except Exception:
            # If service enumeration fails, the GUI will still show processes.
            pass

        results.sort(key=lambda x: (x.color, x.name.lower()))
        return results


class TrustVisualizerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1280x760")
        self.minsize(1050, 650)

        self.trust_db = TrustDatabase()
        self.snapshot = SystemSnapshot(self.trust_db)

        self.items: List[InventoryItem] = []
        self.visible_items: List[InventoryItem] = []
        self.tree_iid_to_item: Dict[str, InventoryItem] = {}
        self.selected_item: Optional[InventoryItem] = None

        self.filter_color = tk.StringVar(value="all")
        self.filter_type = tk.StringVar(value="all")
        self.search_text = tk.StringVar(value="")
        self.status_text = tk.StringVar(value="Ready.")
        self.red_count = tk.StringVar(value="Red: 0")
        self.yellow_count = tk.StringVar(value="Yellow: 0")
        self.green_count = tk.StringVar(value="Green: 0")

        self._configure_theme()
        self._build_ui()
        self.after(250, self.refresh_snapshot)

    def _configure_theme(self) -> None:
        # Some Windows ttk themes partially ignore Treeview tag background colors.
        # The clam theme is more reliable for row level color coding.
        self.configure(bg=THEME["workspace"])
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        self.option_add("*TCombobox*Listbox.background", THEME["primary"])
        self.option_add("*TCombobox*Listbox.foreground", THEME["text"])
        self.option_add("*TCombobox*Listbox.selectBackground", THEME["selected"])
        self.option_add("*TCombobox*Listbox.selectForeground", THEME["text"])

        style.configure(".", font=FONT_TEXT, background=THEME["card"], foreground=THEME["text"])
        style.configure("App.TFrame", background=THEME["workspace"])
        style.configure("Sidebar.TFrame", background=THEME["sidebar"])
        style.configure("Card.TFrame", background=THEME["card"], bordercolor=THEME["border"], relief="solid", borderwidth=1)
        style.configure("Flat.TFrame", background=THEME["card"])
        style.configure("Status.TFrame", background=THEME["sidebar"])
        style.configure("TLabel", background=THEME["card"], foreground=THEME["text"], font=FONT_TEXT)
        style.configure("Sidebar.TLabel", background=THEME["sidebar"], foreground=THEME["text"], font=FONT_TEXT)
        style.configure("Title.TLabel", background=THEME["card"], foreground=THEME["text"], font=FONT_TITLE)
        style.configure("WorkspaceTitle.TLabel", background=THEME["workspace"], foreground=THEME["text"], font=FONT_TITLE)
        style.configure("SidebarTitle.TLabel", background=THEME["sidebar"], foreground=THEME["text"], font=FONT_TITLE)
        style.configure("Section.TLabel", background=THEME["card"], foreground=THEME["muted"], font=FONT_SECTION)
        style.configure("SidebarSection.TLabel", background=THEME["sidebar"], foreground=THEME["muted"], font=FONT_SECTION)
        style.configure(
            "TButton",
            font=FONT_TEXT,
            padding=(10, 5),
            background=THEME["hover"],
            foreground=THEME["text"],
            bordercolor=THEME["border"],
            lightcolor=THEME["hover"],
            darkcolor=THEME["hover"],
            relief="flat",
            focusthickness=0,
        )
        style.configure(
            "Primary.TButton",
            background=THEME["primary"],
            foreground=THEME["text"],
            bordercolor=THEME["primary"],
            lightcolor=THEME["primary"],
            darkcolor=THEME["primary"],
        )
        style.map(
            "TButton",
            background=[("active", THEME["selected"]), ("pressed", THEME["selected"])],
            foreground=[("active", THEME["text"]), ("pressed", THEME["text"])],
        )
        style.map(
            "Primary.TButton",
            background=[("active", "#0f0e13"), ("pressed", "#0f0e13")],
            foreground=[("active", THEME["text"]), ("pressed", THEME["text"])],
        )
        style.configure(
            "TEntry",
            fieldbackground=THEME["primary"],
            background=THEME["primary"],
            foreground=THEME["text"],
            insertcolor=THEME["text"],
            bordercolor=THEME["border"],
            lightcolor=THEME["border"],
            darkcolor=THEME["border"],
            padding=(7, 5),
            relief="flat",
        )
        style.configure(
            "TCombobox",
            fieldbackground=THEME["primary"],
            background=THEME["primary"],
            foreground=THEME["text"],
            arrowcolor=THEME["muted"],
            bordercolor=THEME["border"],
            lightcolor=THEME["border"],
            darkcolor=THEME["border"],
            padding=(7, 4),
            relief="flat",
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", THEME["primary"])],
            selectbackground=[("readonly", THEME["selected"])],
            selectforeground=[("readonly", THEME["text"])],
            foreground=[("readonly", THEME["text"])],
        )
        style.configure(
            "Vertical.TScrollbar",
            background=THEME["hover"],
            troughcolor=THEME["primary"],
            bordercolor=THEME["border"],
            arrowcolor=THEME["muted"],
            relief="flat",
        )
        style.configure(
            "Horizontal.TScrollbar",
            background=THEME["hover"],
            troughcolor=THEME["primary"],
            bordercolor=THEME["border"],
            arrowcolor=THEME["muted"],
            relief="flat",
        )
        style.configure(
            "Treeview",
            rowheight=24,
            font=FONT_TABLE,
            background=THEME["card"],
            fieldbackground=THEME["card"],
            foreground=THEME["text"],
            bordercolor=THEME["border"],
            lightcolor=THEME["border"],
            darkcolor=THEME["border"],
            relief="flat",
        )
        style.configure(
            "Treeview.Heading",
            font=FONT_SECTION,
            background=THEME["hover"],
            foreground=THEME["muted"],
            bordercolor=THEME["border"],
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", THEME["selected"])],
            foreground=[("selected", THEME["text"])],
        )

    def _build_ui(self) -> None:
        self._build_main_area()
        self._build_status_bar()
        self._apply_tree_tags()

    def _build_top_bar(self) -> None:
        pass

    def _build_main_area(self) -> None:
        shell = ttk.Frame(self, style="App.TFrame")
        shell.pack(fill=tk.BOTH, expand=True)

        sidebar = ttk.Frame(shell, width=322, style="Sidebar.TFrame", padding=(16, 16, 16, 12))
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)

        workspace = tk.Frame(shell, bg=THEME["workspace"], bd=0, highlightthickness=0)
        workspace.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self._add_workspace_grid(workspace)

        ttk.Label(sidebar, text="Trust Visualizer", style="SidebarTitle.TLabel").pack(anchor=tk.W)
        ttk.Label(
            sidebar,
            text="PROCESS AND SERVICE AUDIT",
            style="SidebarSection.TLabel",
        ).pack(anchor=tk.W, pady=(2, 22))

        ttk.Label(sidebar, text="FILTERS", style="SidebarSection.TLabel").pack(anchor=tk.W)
        filter_frame = ttk.Frame(sidebar, style="Sidebar.TFrame")
        filter_frame.pack(fill=tk.X, pady=(8, 18))

        ttk.Label(filter_frame, text="TRUST STATE", style="SidebarSection.TLabel").pack(anchor=tk.W, pady=(0, 4))
        color_combo = ttk.Combobox(
            filter_frame,
            textvariable=self.filter_color,
            values=["all", "red", "yellow", "green"],
            state="readonly",
        )
        color_combo.pack(fill=tk.X, pady=(0, 10))
        color_combo.bind("<<ComboboxSelected>>", lambda _e: self.apply_filters())

        ttk.Label(filter_frame, text="ITEM TYPE", style="SidebarSection.TLabel").pack(anchor=tk.W, pady=(0, 4))
        type_combo = ttk.Combobox(
            filter_frame,
            textvariable=self.filter_type,
            values=["all", "process", "service"],
            state="readonly",
        )
        type_combo.pack(fill=tk.X, pady=(0, 10))
        type_combo.bind("<<ComboboxSelected>>", lambda _e: self.apply_filters())

        ttk.Label(filter_frame, text="SEARCH", style="SidebarSection.TLabel").pack(anchor=tk.W, pady=(0, 4))
        search_entry = ttk.Entry(filter_frame, textvariable=self.search_text)
        search_entry.pack(fill=tk.X)
        search_entry.bind("<KeyRelease>", lambda _e: self.apply_filters())

        ttk.Label(sidebar, text="ACTIONS", style="SidebarSection.TLabel").pack(anchor=tk.W, pady=(6, 8))
        actions = ttk.Frame(sidebar, style="Sidebar.TFrame")
        actions.pack(fill=tk.X)
        ttk.Button(actions, text="Refresh Snapshot", command=self.refresh_snapshot, style="Primary.TButton").pack(fill=tk.X, pady=(0, 8))
        ttk.Button(actions, text="Trust Selected", command=self.trust_selected).pack(fill=tk.X, pady=(0, 8))
        ttk.Button(actions, text="Untrust Selected", command=self.untrust_selected).pack(fill=tk.X, pady=(0, 8))
        ttk.Button(actions, text="Copy Details", command=self.copy_selected_details).pack(fill=tk.X, pady=(0, 8))
        ttk.Button(actions, text="Search Online", command=self.search_selected_online).pack(fill=tk.X, pady=(0, 8))
        ttk.Button(actions, text="Export CSV", command=self.export_csv).pack(fill=tk.X)

        ttk.Label(sidebar, text="SUMMARY", style="SidebarSection.TLabel").pack(anchor=tk.W, pady=(24, 8))
        counts = ttk.Frame(sidebar, style="Sidebar.TFrame")
        counts.pack(fill=tk.X)
        ttk.Label(counts, textvariable=self.red_count, style="Sidebar.TLabel").pack(anchor=tk.W, pady=2)
        ttk.Label(counts, textvariable=self.yellow_count, style="Sidebar.TLabel").pack(anchor=tk.W, pady=2)
        ttk.Label(counts, textvariable=self.green_count, style="Sidebar.TLabel").pack(anchor=tk.W, pady=2)

        ttk.Label(sidebar, text="COLOR MEANING", style="SidebarSection.TLabel").pack(anchor=tk.W, pady=(24, 8))
        ttk.Label(sidebar, text="RED: Unknown, review first.", style="Sidebar.TLabel", wraplength=280).pack(anchor=tk.W, pady=2)
        ttk.Label(sidebar, text="YELLOW: Baseline Windows item.", style="Sidebar.TLabel", wraplength=280).pack(anchor=tk.W, pady=2)
        ttk.Label(sidebar, text="GREEN: User trusted item.", style="Sidebar.TLabel", wraplength=280).pack(anchor=tk.W, pady=2)

        content = workspace

        ttk.Label(content, text="Inventory", style="WorkspaceTitle.TLabel").pack(anchor=tk.W, padx=18, pady=(16, 8))

        table_card = ttk.Frame(content, style="Card.TFrame", padding=1)
        table_card.pack(fill=tk.BOTH, expand=True, padx=18)

        columns = (
            "type",
            "name",
            "status",
            "pid",
            "user",
            "identifier",
            "explanation",
        )
        headings = {
            "type": "Type",
            "name": "Name",
            "status": "Status",
            "pid": "PID",
            "user": "User",
            "identifier": "Identifier / Path",
            "explanation": "Explanation",
        }
        widths = {
            "type": 86,
            "name": 190,
            "status": 90,
            "pid": 70,
            "user": 160,
            "identifier": 340,
            "explanation": 420,
        }

        self.tree = ttk.Treeview(table_card, columns=columns, show="headings", selectmode="browse")
        for col in columns:
            self.tree.heading(col, text=headings[col].upper(), command=lambda c=col: self.sort_by(c))
            self.tree.column(col, width=widths[col], anchor=tk.W, stretch=True)

        y_scroll = ttk.Scrollbar(table_card, orient=tk.VERTICAL, command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_card, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")

        table_card.rowconfigure(0, weight=1)
        table_card.columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)
        self.tree.bind("<Double-1>", lambda _e: self.copy_selected_details())

        details_card = ttk.Frame(content, style="Card.TFrame", padding=(12, 10))
        details_card.pack(fill=tk.X, padx=18, pady=(12, 12))

        ttk.Label(details_card, text="Selected Item Details", style="Title.TLabel").pack(anchor=tk.W, pady=(0, 8))

        self.detail_text = tk.Text(
            details_card,
            wrap=tk.WORD,
            height=9,
            padx=10,
            pady=8,
            bg=THEME["primary"],
            fg=THEME["text"],
            insertbackground=THEME["text"],
            selectbackground=THEME["selected"],
            selectforeground=THEME["text"],
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1,
            highlightbackground=THEME["border"],
            highlightcolor=THEME["border"],
            font=FONT_TEXT,
        )
        self.detail_text.pack(fill=tk.X)
        self.detail_text.configure(state=tk.DISABLED)

        button_frame = ttk.Frame(details_card, style="Flat.TFrame")
        button_frame.pack(fill=tk.X, pady=(10, 0))

        ttk.Button(button_frame, text="Copy Name", command=lambda: self.copy_field("name")).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(button_frame, text="Copy Path", command=lambda: self.copy_field("exe")).pack(side=tk.LEFT, padx=6)
        ttk.Button(button_frame, text="Compute SHA-256", command=self.compute_selected_hash).pack(side=tk.LEFT, padx=6)

    def _add_workspace_grid(self, parent: tk.Frame) -> None:
        canvas = tk.Canvas(
            parent,
            bg=THEME["workspace"],
            bd=0,
            highlightthickness=0,
            takefocus=False,
        )
        canvas.place(relx=0, rely=0, relwidth=1, relheight=1)

        def draw_grid(_event=None) -> None:
            canvas.delete("grid")
            width = canvas.winfo_width()
            height = canvas.winfo_height()
            spacing = 16
            for x in range(0, width + spacing, spacing):
                for y in range(0, height + spacing, spacing):
                    canvas.create_oval(x, y, x + 1, y + 1, fill=THEME["grid"], outline="", tags="grid")

        canvas.bind("<Configure>", draw_grid)

    def _build_status_bar(self) -> None:
        frame = ttk.Frame(self, padding=(338, 5, 12, 5), style="Status.TFrame")
        frame.pack(side=tk.BOTTOM, fill=tk.X)

        ttk.Label(frame, textvariable=self.status_text, style="Sidebar.TLabel").pack(side=tk.LEFT)

    def _apply_tree_tags(self) -> None:
        # Row-level color coding. The trust state is shown by the entire row color,
        # not by a text label that says RED/YELLOW/GREEN.
        self.tree.tag_configure("red", background="#c81e3a", foreground=THEME["text"])
        self.tree.tag_configure("yellow", background="#ffff00", foreground=THEME["primary"])
        self.tree.tag_configure("green", background="#1f6f3f", foreground=THEME["text"])

    def set_status(self, message: str) -> None:
        self.status_text.set(message)
        self.update_idletasks()

    def refresh_snapshot(self) -> None:
        self.set_status("Collecting process and service snapshot...")

        def worker():
            try:
                items = self.snapshot.collect()
                self.after(0, lambda: self._load_items(items))
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror("Snapshot failed", str(exc)))
                self.after(0, lambda: self.set_status("Snapshot failed."))

        threading.Thread(target=worker, daemon=True).start()

    def _load_items(self, items: List[InventoryItem]) -> None:
        self.items = items
        self.apply_filters()
        self.update_counts()
        self.set_status(f"Snapshot loaded: {len(self.items)} total items.")

    def apply_filters(self) -> None:
        color = self.filter_color.get()
        item_type = self.filter_type.get()
        query = self.search_text.get().strip().lower()

        filtered = []
        for item in self.items:
            if color != "all" and item.color != color:
                continue
            if item_type != "all" and item.item_type != item_type:
                continue
            if query and query not in item.searchable_text():
                continue
            filtered.append(item)

        self.visible_items = filtered
        self.populate_tree()

    def populate_tree(self) -> None:
        for row in self.tree.get_children():
            self.tree.delete(row)

        self.tree_iid_to_item.clear()

        for index, item in enumerate(self.visible_items):
            iid = f"item_{index}_{item.item_type}_{item.name}_{item.pid}"
            values = (
                item.item_type,
                item.name,
                item.status,
                item.pid,
                item.username,
                item.identifier,
                item.explanation,
            )
            self.tree.insert("", tk.END, iid=iid, values=values, tags=(item.color,))
            self.tree_iid_to_item[iid] = item

        self.update_counts()

    def update_counts(self) -> None:
        red = sum(1 for item in self.items if item.color == "red")
        yellow = sum(1 for item in self.items if item.color == "yellow")
        green = sum(1 for item in self.items if item.color == "green")
        self.red_count.set(f"Red: {red}")
        self.yellow_count.set(f"Yellow: {yellow}")
        self.green_count.set(f"Green: {green}")

    def sort_by(self, column: str) -> None:
        def value(item: InventoryItem):
            mapping = {
                "type": item.item_type,
                "name": item.name.lower(),
                "status": item.status,
                "pid": int(item.pid) if str(item.pid).isdigit() else -1,
                "user": item.username.lower(),
                "identifier": item.identifier.lower(),
                "explanation": item.explanation.lower(),
            }
            return mapping.get(column, "")

        self.visible_items.sort(key=value)
        self.populate_tree()

    def on_tree_select(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            self.selected_item = None
            self.show_details(None)
            return
        iid = selection[0]
        self.selected_item = self.tree_iid_to_item.get(iid)
        self.show_details(self.selected_item)

    def show_details(self, item: Optional[InventoryItem]) -> None:
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)

        if item is None:
            self.detail_text.insert(tk.END, "No item selected.")
        else:
            lines = [
                f"Trust Status: {item.color.upper()}",
                f"Type: {item.item_type}",
                f"Name: {item.name}",
                f"Identifier: {item.identifier}",
                f"Status: {item.status}",
                f"PID: {item.pid}",
                f"User: {item.username}",
                f"Executable Path: {item.exe}",
                f"Command Line: {item.cmdline}",
                f"Service Name: {item.display_name}",
                f"Service Start Type: {item.start_type}",
                f"Service Description: {item.description}",
                f"Explanation: {item.explanation}",
                f"Trust Reason: {item.trust_reason}",
                f"SHA-256: {item.sha256}",
                "",
                "Recommended review method:",
                "1. Read the name, path, publisher information, and service description.",
                "2. Search online if the item is red or unfamiliar.",
                "3. Trust only after the user has a defensible reason.",
            ]
            self.detail_text.insert(tk.END, "\n".join(lines))

        self.detail_text.configure(state=tk.DISABLED)

    def trust_selected(self) -> None:
        item = self.require_selection()
        if not item:
            return

        reason = self.prompt_reason(
            title="Trust item",
            prompt=f"Reason for trusting {item.name}:",
            default="Reviewed and accepted as normal on this machine.",
        )
        if reason is None:
            return

        self.trust_db.trust_item(item, reason)
        self.reclassify_all()
        self.set_status(f"Trusted: {item.name}")

    def untrust_selected(self) -> None:
        item = self.require_selection()
        if not item:
            return

        if not messagebox.askyesno("Untrust item", f"Remove trust entry for {item.name}?"):
            return

        self.trust_db.untrust_item(item)
        self.reclassify_all()
        self.set_status(f"Removed trust entry: {item.name}")

    def reclassify_all(self) -> None:
        self.items = [self.trust_db.classify(item) for item in self.items]
        self.apply_filters()
        self.update_counts()
        self.show_details(self.selected_item)

    def copy_selected_details(self) -> None:
        item = self.require_selection()
        if not item:
            return
        text = json.dumps(asdict(item), indent=2)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status(f"Copied details for {item.name} to clipboard.")

    def copy_field(self, field: str) -> None:
        item = self.require_selection()
        if not item:
            return
        value = getattr(item, field, "")
        if not value:
            self.set_status(f"No {field} value to copy.")
            return
        self.clipboard_clear()
        self.clipboard_append(str(value))
        self.set_status(f"Copied {field} for {item.name}.")

    def search_selected_online(self) -> None:
        item = self.require_selection()
        if not item:
            return

        # VirusTotal is most useful when searching by file hash.
        # If the user has computed a SHA 256 value, search that directly.
        if item.sha256:
            query = item.sha256
            vt_url = f"https://www.virustotal.com/gui/search/{urllib.parse.quote(query)}"
            webbrowser.open(vt_url)
            self.set_status(f"Opened VirusTotal hash search for {item.name}.")
            return

        # If no hash is available, use a broader web search instead.
        # This works better for process names, service names, and local file paths.
        query_parts = [
            item.name,
            item.display_name,
            item.exe,
            "process",
            "service",
            "security",
            "malware",
            "VirusTotal",
        ]

        query = " ".join(part for part in query_parts if part).strip()
        search_url = f"https://www.google.com/search?q={urllib.parse.quote(query)}"

        webbrowser.open(search_url)
        self.set_status(f"Opened web search for {item.name}.")

    def compute_selected_hash(self) -> None:
        item = self.require_selection()
        if not item:
            return

        if item.item_type != "process" or not item.exe:
            messagebox.showinfo("SHA-256 unavailable", "SHA-256 is only available for process executable paths.")
            return

        path = Path(item.exe)
        if not path.exists():
            messagebox.showinfo("SHA-256 unavailable", "Executable path is unavailable or inaccessible.")
            return

        self.set_status(f"Computing SHA-256 for {item.name}...")

        def worker():
            try:
                digest = sha256_file(path)
                item.sha256 = digest
                self.after(0, lambda: self.show_details(item))
                self.after(0, lambda: self.set_status(f"SHA-256 computed for {item.name}."))
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror("Hash failed", str(exc)))
                self.after(0, lambda: self.set_status("Hash failed."))

        threading.Thread(target=worker, daemon=True).start()

    def export_csv(self) -> None:
        if not self.items:
            messagebox.showinfo("No data", "No snapshot data to export.")
            return

        default_name = f"process_service_snapshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        path = filedialog.asksaveasfilename(
            title="Export snapshot to CSV",
            defaultextension=".csv",
            initialfile=default_name,
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )
        if not path:
            return

        fields = list(asdict(self.items[0]).keys())
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.DictWriter(f, fieldnames=fields)
                writer.writeheader()
                for item in self.items:
                    writer.writerow(asdict(item))
            self.set_status(f"Exported CSV: {path}")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))

    def require_selection(self) -> Optional[InventoryItem]:
        if self.selected_item is None:
            messagebox.showinfo("No selection", "Select a process or service first.")
            return None
        return self.selected_item

    def prompt_reason(self, title: str, prompt: str, default: str = "") -> Optional[str]:
        dialog = ReasonDialog(self, title, prompt, default)
        self.wait_window(dialog)
        return dialog.result


class ReasonDialog(tk.Toplevel):
    def __init__(self, parent: tk.Tk, title: str, prompt: str, default: str = "") -> None:
        super().__init__(parent)
        self.title(title)
        self.geometry("520x180")
        self.resizable(False, False)
        self.configure(bg=THEME["card"])
        self.result: Optional[str] = None

        self.transient(parent)
        self.grab_set()

        frame = ttk.Frame(self, padding=12, style="Card.TFrame")
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text=prompt).pack(anchor=tk.W, pady=(0, 6))
        self.entry = ttk.Entry(frame, width=70)
        self.entry.pack(fill=tk.X)
        self.entry.insert(0, default)
        self.entry.select_range(0, tk.END)
        self.entry.focus_set()

        buttons = ttk.Frame(frame, style="Flat.TFrame")
        buttons.pack(fill=tk.X, pady=(18, 0))

        ttk.Button(buttons, text="Cancel", command=self.cancel).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(buttons, text="Trust", command=self.ok, style="Primary.TButton").pack(side=tk.RIGHT)

        self.bind("<Return>", lambda _e: self.ok())
        self.bind("<Escape>", lambda _e: self.cancel())

    def ok(self) -> None:
        self.result = self.entry.get().strip() or "Reviewed and trusted by user."
        self.destroy()

    def cancel(self) -> None:
        self.result = None
        self.destroy()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            block = f.read(chunk_size)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def ensure_windows_warning() -> None:
    if platform.system().lower() != "windows":
        messagebox.showwarning(
            "Windows recommended",
            "This app is designed for Windows 10. Process viewing may work here, but Windows service viewing requires Windows."
        )


def main() -> None:
    app = TrustVisualizerApp()
    app.after(500, ensure_windows_warning)
    app.mainloop()


if __name__ == "__main__":
    main()
