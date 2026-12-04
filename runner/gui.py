"""Simple window for the CTF agent, so you don't have to use cmd.

Drop challenge files onto the window (or use Browse). They are copied into
../challenges and the prompt is filled in for you. Needs: pip install tkinterdnd2
(without it the window still works, just without drag and drop).

Run with:  python gui.py   (or double-click run_gui.bat)
"""
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.parse
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    BaseTk = TkinterDnD.Tk
    HAS_DND = True
except ImportError:
    BaseTk = tk.Tk
    HAS_DND = False

try:
    import caldera_client
except Exception:
    caldera_client = None
try:
    import sliver_client
except Exception:
    sliver_client = None
try:
    import c2_queue
except Exception:
    c2_queue = None
try:
    import omniroute_launcher
except Exception:
    omniroute_launcher = None
try:
    import settings as app_settings
except Exception:
    app_settings = None

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parent / "output"
CHALLENGES = HERE.parent / "challenges"
REPORTS = HERE.parent / "writeups" / "runs"
PROMPT_TEMPLATE = "The challenge is {name}. Find the flag. Use the tools and report it when found."
DEFAULT_PROMPT = PROMPT_TEMPLATE.format(name="ch15.exe")
# One prompt per mode, so the text never says "find the flag" in a recon mode.
WEB_PROMPTS = {
    "ctf": "The challenge is a web challenge at {url}. Find the flag. Use http_fetch and cypress_inspect on that site and report it when found.",
    "recon": "Passive recon of {url}. Collect indicators (hosts, redirects, scripts, server stack) and report them.",
    "blue": "Blue team analysis of {url}. Collect indicators and write the findings for a defender.",
    "red": "Analyse how {url} is built and what it is designed to do, from fetched evidence only.",
    "pentest": "Active pentest of {url}, which I own or am explicitly authorized to test. Use every available "
              "tool, including nmap_scan and ffuf_scan, and report the findings with severity and remediation.",
}


MODES = [("CTF flag hunt", "ctf"), ("Passive recon", "recon"), ("Blue team", "blue"), ("Red team (analysis)", "red"),
         ("Pentest (own target)", "pentest")]

# What each mode button actually does. Kept here (not derived from agent.py at runtime) so opening the
# window never depends on agent.py's own imports (config.py, which requires an OmniRoute key to be set).
# If a mode's behavior in agent.py changes, update this text to match -- it's the one thing in this file
# that can silently drift out of sync with reality, since nothing enforces it.
MODE_INFO = [
    ("CTF flag hunt (ctf)",
     "Looks for a flag. Ends when the model calls report_flag, or the step limit is hit.",
     ["Files: list_files, read_file, run_tool, crack_zip, extract_zip/extract_plain_zip, extract_steghide, "
      "try_steghide, decompile_java (hidden only if the prompt is a URL and doesn't also ask for files)",
      "Built-in helpers: read_range, grep_files, file_hashes, checksec, notes, decode, hash_identify, rsa_solve",
      "Kali programs: pcap, memory, disk, r2_run, gdb_static, stegseek_crack, john_crack",
      "Web (if the prompt has a URL): http_fetch, http_download, cypress_inspect, cloak_check, sample_page, "
      "security_headers, tls_info, tech_fingerprint -- follows redirects to new hosts by default",
      "Network (if the prompt names a host, e.g. a URL or a bare domain, or 'nc host port'): nmap_scan, "
      "ffuf_scan -- ONLY against that one host; refuses anything else, including localhost/this machine",
      "Caldera/Sliver lab tools (if configured) -- read-only status, or request-only for anything that "
      "changes server state"]),
    ("Passive recon (recon)",
     "No flag hunt. Investigates ONE website and ends by calling report_findings with an IOC table the "
     "tool builds from what was actually fetched (hosts, lookalikes, downloads, redirects, Cloudflare "
     "tokens, a user-agent cloak check run automatically before the model starts).",
     ["Web only: http_fetch, http_download, cypress_inspect, cloak_check, sample_page, security_headers, "
      "tls_info, tech_fingerprint -- all of these are passive (a normal page load and a normal TLS "
      "handshake, nothing an ordinary visitor's browser wouldn't also do)",
      "Stays on the one host named in the prompt; does NOT follow redirects to other hosts unless the "
      "prompt says so",
      "No path guessing, no forms, no logins, no nmap_scan/ffuf_scan, no Caldera/Sliver -- this mode is for "
      "a site you do NOT control, so it only reads what the site itself links, loads or redirects to"]),
    ("Blue team (blue)",
     "Same passive recon as above, but the findings are written for a defender: each indicator gets a "
     "severity, a detection/blocking idea, and a next step.",
     ["Same tool access as Passive recon -- no active techniques, same single-host lock"]),
    ("Red team (analysis) (red)",
     "Same passive recon as above, but the findings are written as an adversary-perspective breakdown of "
     "how the site is built and what it targets. Still analysis of fetched evidence only.",
     ["Same tool access as Passive recon -- no active techniques, same single-host lock",
      "Does not exploit, probe, or reach anything the site does not itself link to"]),
    ("Pentest, own target (pentest)",
     "For a target YOU own or are explicitly authorized to test. No flag hunt -- actively assesses the "
     "target and ends by calling report_findings with a structured report: each issue, its evidence, a "
     "severity, and a remediation step. Only ever turns on from this button -- typing the word 'pentest' "
     "into a prompt in another mode does NOT unlock these tools.",
     ["Same full tool access as CTF flag hunt, including nmap_scan and ffuf_scan (actively probes ports "
      "and hidden paths) -- the difference from CTF mode is what it does with that access and how it "
      "reports, not which tools it can call",
      "Still scope-locked to the one host named in the prompt; nmap_scan/ffuf_scan still refuse "
      "localhost/this machine unconditionally, same as every other mode",
      "Does not guess credentials, submit forms, or try to log in -- it enumerates and identifies "
      "exposure, it does not attempt to break in",
      "Follows redirects to new hosts by default, like CTF mode"]),
]


class InfoWindow(tk.Toplevel):
    """A real window that opens on click and stays open until the user closes it -- unlike a hover
    tooltip, it doesn't vanish the moment the mouse moves. Scrolls if the content is tall. Reusable for
    any other "click for details" popup later."""

    def __init__(self, parent, title, build_body):
        super().__init__(parent)
        self.title(title)
        self.configure(bg=BG)
        self.geometry("480x560")
        self.minsize(360, 300)
        self.transient(parent)

        make_button(self, "Close", self.destroy, primary=True).pack(side="bottom", pady=(0, 14))

        canvas = tk.Canvas(self, bg=BG, highlightthickness=0)
        scroll = tk.Scrollbar(self, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        body = tk.Frame(canvas, bg=BG, padx=18, pady=14)
        window = canvas.create_window((0, 0), window=body, anchor="nw")
        body.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(window, width=e.width))
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))
        self.bind("<Destroy>", lambda e: canvas.unbind_all("<MouseWheel>") if e.widget is self else None)

        build_body(body)
        self.focus_set()


def _build_mode_info_body(parent):
    tk.Label(parent, text="What each mode does", bg=BG, fg=TEXT,
            font=("Segoe UI Semibold", 12)).pack(anchor="w", pady=(0, 10))
    for title, summary, tools in MODE_INFO:
        tk.Label(parent, text=title, bg=BG, fg=ACCENT, font=("Segoe UI Semibold", 10),
                anchor="w", justify="left").pack(anchor="w", pady=(10, 2))
        tk.Label(parent, text=summary, bg=BG, fg=TEXT, font=UI_FONT, anchor="w", justify="left",
                wraplength=420).pack(anchor="w")
        for line in tools:
            tk.Label(parent, text="• " + line, bg=BG, fg=MUTED, font=("Segoe UI", 9), anchor="w",
                    justify="left", wraplength=400).pack(anchor="w", padx=(10, 0), pady=(3, 0))
    tk.Label(parent, text="Every tool can be turned off per-mode-group in Settings. Nothing here ever "
                         "runs a challenge binary.", bg=BG, fg=MUTED, font=("Segoe UI", 9, "italic"),
            anchor="w", justify="left", wraplength=420).pack(anchor="w", pady=(14, 0))
# Leading tags the GUI puts on the prompt: [mode: x], [follow: on|off], [files: on]. agent.py reads them.
TAGS_RE = re.compile(r"^(\[(?:mode|follow|files):\s*\w+\]\s*)+")


def default_follow(mode):
    """Flag hunts and pentest follow redirects to other hosts by default; recon modes do not (matches agent.py)."""
    return mode in ("ctf", "pentest")


def kill_tree(proc):
    """Stop a process and everything it started (WSL, npx, Electron), not just the Python parent."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        proc.terminate()


# Soft dark palette: low glare, one accent colour.
BG = "#1e2128"        # window
PANEL = "#272b34"     # cards, buttons
FIELD = "#1a1d23"     # inputs and log
BORDER = "#363b47"
TEXT = "#d7dae0"
MUTED = "#8b93a1"
ACCENT = "#6aa5e8"
ACCENT_DIM = "#2f4a6b"
GOOD = "#7bc47f"
BAD = "#e07a7a"
DROP_IDLE = PANEL
DROP_HOT = "#2d3b52"
UI_FONT = ("Segoe UI", 10)
MONO_FONT = ("Consolas", 10)


def _hover(widget, normal, hot):
    widget.bind("<Enter>", lambda e: widget.config(bg=hot) if str(widget["state"]) != "disabled" else None)
    widget.bind("<Leave>", lambda e: widget.config(bg=normal))


def make_button(parent, text, command, primary=False, **kw):
    normal, hot = (ACCENT, "#8bbcf0") if primary else (PANEL, BORDER)
    b = tk.Button(parent, text=text, command=command, bg=normal, activebackground=hot,
                  fg="#10131a" if primary else TEXT, activeforeground="#10131a" if primary else TEXT,
                  disabledforeground=MUTED, relief="flat", bd=0, padx=14, pady=6, cursor="hand2",
                  font=("Segoe UI Semibold", 10) if primary else UI_FONT, **kw)
    _hover(b, normal, hot)
    return b


def make_section(parent, title):
    """A small muted heading above a group of controls. side='left' (not the default 'top') so a caller
    can pack something else, like an info icon, beside it on the same row afterward."""
    wrap = tk.Frame(parent, bg=BG)
    wrap.pack(fill="x", pady=(10, 0))
    tk.Label(wrap, text=title.upper(), bg=BG, fg=MUTED, font=("Segoe UI Semibold", 8)).pack(
        side="left", anchor="w", pady=(0, 4))
    return wrap


class AgentGUI(BaseTk):
    def __init__(self):
        super().__init__()
        self.title("CTF Agent")
        self.geometry("880x720")
        self.minsize(720, 560)
        self.configure(bg=BG)
        # Defaults for every classic tk widget, including the C2 window.
        for pattern, value in (
            ("*Background", BG), ("*Foreground", TEXT), ("*Font", UI_FONT),
            ("*Entry.Background", FIELD), ("*Entry.insertBackground", TEXT),
            ("*Entry.relief", "flat"), ("*Entry.highlightThickness", 1),
            ("*Entry.highlightBackground", BORDER), ("*Entry.highlightColor", ACCENT),
            ("*Listbox.Background", FIELD), ("*Listbox.relief", "flat"),
            ("*Listbox.highlightThickness", 1), ("*Listbox.highlightBackground", BORDER),
            ("*Listbox.selectBackground", ACCENT_DIM), ("*Listbox.selectForeground", TEXT),
            ("*Text.Background", FIELD), ("*Text.relief", "flat"), ("*Text.insertBackground", TEXT),
            ("*Button.Background", PANEL), ("*Button.relief", "flat"), ("*Button.borderWidth", 0),
            ("*Button.activeBackground", BORDER), ("*Button.activeForeground", TEXT),
            ("*Checkbutton.selectColor", FIELD), ("*Checkbutton.activeBackground", BG),
            ("*LabelFrame.Foreground", MUTED), ("*LabelFrame.relief", "groove"),
        ):
            self.option_add(pattern, value)
        self.cfg = app_settings.load() if app_settings else {}  # user settings (Settings window)
        self.last_report = None  # path from the agent's "[report] ..." line
        self.queue = queue.Queue()
        self.proc = None
        self.stopped = False  # True when the user pressed Stop for the current run
        self.files = []  # names inside the challenges folder, in the order they were added
        self.prompt_kind = "file"  # "file", "url" or "custom" (typed by hand); decides if a mode change rewrites it
        self.last_url = ""
        self._setting = False  # True while the program (not the user) is writing the prompt
        self.max_steps = 20
        self.run_started = None
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Agent.Horizontal.TProgressbar", troughcolor=FIELD, background=ACCENT,
                        bordercolor=BORDER, lightcolor=ACCENT, darkcolor=ACCENT, thickness=6)
        style.configure("TCombobox", fieldbackground=FIELD, background=PANEL, foreground=TEXT, arrowcolor=TEXT,
                        bordercolor=BORDER, lightcolor=PANEL, darkcolor=PANEL, padding=4)
        style.map("TCombobox", fieldbackground=[("readonly", FIELD)], foreground=[("readonly", TEXT)],
                  selectbackground=[("readonly", FIELD)], selectforeground=[("readonly", TEXT)])
        for pattern, value in (("*TCombobox*Listbox.background", FIELD), ("*TCombobox*Listbox.foreground", TEXT),
                               ("*TCombobox*Listbox.selectBackground", ACCENT_DIM),
                               ("*TCombobox*Listbox.selectForeground", TEXT)):
            self.option_add(pattern, value)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        outer = tk.Frame(self, bg=BG, padx=18, pady=14)
        outer.pack(fill="both", expand=True)

        header = tk.Frame(outer, bg=BG)
        header.pack(fill="x")
        tk.Label(header, text="CTF Agent", bg=BG, fg=TEXT, font=("Segoe UI Semibold", 16)).pack(side="left")
        make_button(header, "Settings", self.open_settings).pack(side="right", padx=(14, 0))
        self.status = tk.Label(header, text="Ready", bg=BG, fg=MUTED, anchor="e")
        self.status.pack(side="right")
        self.omni_label = tk.Label(header, text="OmniRoute: checking...", bg=BG, fg=MUTED, anchor="e")
        self.omni_label.pack(side="right", padx=(0, 18))

        # Target: files or a URL
        make_section(outer, "Target")
        zone_text = ("Drop challenge files or folders here, or use Browse" if HAS_DND
                     else "Drag and drop unavailable (pip install tkinterdnd2). Use Browse.")
        self.drop = tk.Label(outer, text=zone_text, bg=DROP_IDLE, fg=MUTED, height=3,
                             highlightthickness=1, highlightbackground=BORDER, font=UI_FONT)
        self.drop.pack(fill="x")
        if HAS_DND:
            for w in (self.drop, self):
                w.drop_target_register(DND_FILES)
                w.dnd_bind("<<Drop>>", self.on_drop)
                w.dnd_bind("<<DropEnter>>", lambda e: self.drop.config(bg=DROP_HOT))
                w.dnd_bind("<<DropLeave>>", lambda e: self.drop.config(bg=DROP_IDLE))

        mid = tk.Frame(outer, bg=BG)
        mid.pack(fill="x", pady=(8, 0))
        self.listbox = tk.Listbox(mid, height=3, exportselection=False, font=MONO_FONT, activestyle="none")
        self.listbox.pack(side="left", fill="x", expand=True)
        self.listbox.bind("<<ListboxSelect>>", self.on_select)
        side = tk.Frame(mid, bg=BG)
        side.pack(side="left", padx=(8, 0))
        make_button(side, "Browse...", self.browse).pack(fill="x", pady=(0, 4))
        make_button(side, "Clear list", self.clear_files).pack(fill="x")
        tk.Label(outer, text="Click a file to make it the main target.", bg=BG, fg=MUTED,
                 font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(4, 0))

        urlrow = tk.Frame(outer, bg=BG)
        urlrow.pack(fill="x", pady=(8, 0))
        tk.Label(urlrow, text="Web URL", bg=BG, fg=MUTED).pack(side="left")
        self.url = tk.Entry(urlrow, font=UI_FONT)
        self.url.pack(side="left", fill="x", expand=True, padx=8, ipady=5)
        self.url.bind("<Return>", lambda e: self.use_url())
        make_button(urlrow, "Use URL", self.use_url).pack(side="left")

        # Mode buttons: they tag the prompt as "[mode: x]", which agent.py reads.
        mode_header = make_section(outer, "Mode")
        info_icon = tk.Label(mode_header, text="ⓘ", bg=BG, fg=ACCENT, font=("Segoe UI", 10, "bold"),
                             cursor="hand2")
        info_icon.pack(side="left", padx=(6, 0))
        info_icon.bind("<Button-1>", lambda e: InfoWindow(self, "Mode info", _build_mode_info_body))
        modes = tk.Frame(outer, bg=BG)
        modes.pack(fill="x")
        self.mode = tk.StringVar(value=self.cfg.get("default_mode", "ctf"))
        for label, key in MODES:
            tk.Radiobutton(modes, text=label, value=key, variable=self.mode, indicatoron=False,
                           bg=PANEL, fg=TEXT, selectcolor=ACCENT_DIM, activebackground=BORDER,
                           activeforeground=TEXT, relief="flat", bd=0, padx=14, pady=6, cursor="hand2",
                           font=UI_FONT, command=self.on_mode).pack(side="left", padx=(0, 4))

        # Options that were hidden prompt phrases. They add [follow: ...] / [files: on] tags.
        opts = tk.Frame(outer, bg=BG)
        opts.pack(fill="x", pady=(8, 0))
        self.follow = tk.BooleanVar(value=default_follow(self.mode.get()))
        self.files_ok = tk.BooleanVar(value=False)
        for text, var in (("Follow redirects to other hosts", self.follow),
                          ("Also allow local challenge files", self.files_ok)):
            tk.Checkbutton(opts, text=text, variable=var, bg=BG, fg=TEXT, selectcolor=FIELD,
                           activebackground=BG, activeforeground=TEXT, command=self.refresh_prompt,
                           font=UI_FONT).pack(side="left", padx=(0, 16))

        # Prompt and run controls
        make_section(outer, "Prompt")
        top = tk.Frame(outer, bg=BG)
        top.pack(fill="x")
        self.prompt_var = tk.StringVar(value=DEFAULT_PROMPT)
        self.prompt = tk.Entry(top, font=UI_FONT, textvariable=self.prompt_var)
        self.prompt_var.trace_add("write", self._prompt_edited)
        self.prompt.pack(side="left", fill="x", expand=True, ipady=6)
        self.run_btn = make_button(top, "Run", self.run, primary=True, width=8)
        self.run_btn.pack(side="left", padx=(10, 0))
        self.stop_btn = make_button(top, "Stop", self.stop, width=6, state="disabled")
        self.stop_btn.pack(side="left", padx=(6, 0))

        # Progress: step count, what is running now, elapsed time
        prog = tk.Frame(outer, bg=BG)
        prog.pack(fill="x", pady=(10, 0))
        self.progress_label = tk.Label(prog, text="Idle", bg=BG, fg=MUTED, anchor="w")
        self.progress_label.pack(side="left")
        self.elapsed_label = tk.Label(prog, text="", bg=BG, fg=MUTED, anchor="e")
        self.elapsed_label.pack(side="right")
        self.bar = ttk.Progressbar(outer, style="Agent.Horizontal.TProgressbar", maximum=self.max_steps, value=0)
        self.bar.pack(fill="x", pady=(4, 0))

        # Output
        make_section(outer, "Output")
        self.log = scrolledtext.ScrolledText(
            outer, font=MONO_FONT, wrap="word", bg=FIELD, fg=TEXT, insertbackground=TEXT,
            relief="flat", padx=12, pady=10, highlightthickness=1, highlightbackground=BORDER,
            selectbackground=ACCENT_DIM)
        self.log.pack(fill="both", expand=True)
        self.log.tag_config("info", foreground=ACCENT)
        self.log.tag_config("good", foreground=GOOD)
        self.log.tag_config("bad", foreground=BAD)
        self.log.tag_config("dim", foreground=MUTED)

        bottom = tk.Frame(outer, bg=BG)
        bottom.pack(fill="x", pady=(10, 0))
        for text, cmd in (("Clear", lambda: self.log.delete("1.0", "end")),
                          ("Output folder", self.open_output),
                          ("Challenges folder", self.open_challenges),
                          ("Last report", self.open_last_report),
                          ("Reports", self.open_reports),
                          ("C2 Lab Tools...", self.open_c2_tools)):
            make_button(bottom, text, cmd).pack(side="left", padx=(0, 6))

        self.refresh_prompt()  # puts the default mode's tag on the starting prompt
        self.apply_font()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self.pump)
        self.after(400, self.startup_omniroute)

    def add_log(self, line):
        """Append one line of agent output, coloured by what it is."""
        low = line.lower()
        if line.startswith("[report] ") and "could not" not in line:
            self.last_report = line[len("[report] "):].strip()
        if line.startswith(("[mode]", "[settings]", "[scope]", "[web", "[recon]", "[report]", "[log]", "[target]")):
            tag = "info"
        elif line.startswith("RESULT:") and "no flag found" not in line:
            tag = "good"
        elif "refused" in low or "failed" in low or "error" in low or "no flag found" in low:
            tag = "bad"
        elif line.startswith(("[step ", "[steps]", "[pin]")) or (line.startswith("[") and "->" in line):
            tag = "dim"
        else:
            tag = ""
        self.log.insert("end", line, tag) if tag else self.log.insert("end", line)

    def open_c2_tools(self):
        C2ToolsWindow(self)

    # ---- file handling ----
    def on_drop(self, event):
        self.drop.config(bg=DROP_IDLE)
        self.add_paths(self.tk.splitlist(event.data))

    def browse(self):
        paths = filedialog.askopenfilenames(title="Choose challenge files")
        if paths:
            self.add_paths(paths)

    def add_paths(self, paths):
        CHALLENGES.mkdir(exist_ok=True)
        added = []
        for raw in paths:
            src = Path(raw)
            if not src.exists():
                continue
            dest = CHALLENGES / src.name
            try:
                if src.resolve() != dest.resolve():
                    if src.is_dir():
                        shutil.copytree(src, dest, dirs_exist_ok=True)
                    else:
                        shutil.copy2(src, dest)
            except Exception as e:
                self.status.config(text=f"Copy failed: {src.name} ({e})")
                continue
            if src.name not in self.files:
                self.files.append(src.name)
                self.listbox.insert("end", src.name)
            added.append(src.name)
        if added:
            self.listbox.selection_clear(0, "end")
            self.select_target(added[0])
            self.status.config(text=f"Added {len(added)} item(s) to challenges/")

    def build_tags(self):
        """Tags for the current mode and options. Defaults add nothing, so a plain flag hunt has no tags."""
        mode = self.mode.get()
        tags = [] if mode == "ctf" else [f"[mode: {mode}]"]
        if self.follow.get() != default_follow(mode):
            tags.append(f"[follow: {'on' if self.follow.get() else 'off'}]")
        if self.files_ok.get():
            tags.append("[files: on]")
        return " ".join(tags) + (" " if tags else "")

    def set_prompt(self, text):
        """Replace the prompt text, keeping the current tags."""
        text = TAGS_RE.sub("", text)
        self._setting = True
        try:
            self.prompt_var.set(self.build_tags() + text)
        finally:
            self._setting = False

    def _prompt_edited(self, *_):
        if not self._setting:
            self.prompt_kind = "custom"  # typed by hand: a mode change must not overwrite the text

    def refresh_prompt(self):
        """Rebuild the prompt after a mode or option change. Generated prompts are regenerated for the new mode."""
        if self.prompt_kind == "url" and self.last_url:
            self.set_prompt(WEB_PROMPTS[self.mode.get()].format(url=self.last_url))
        else:
            self.set_prompt(self.prompt_var.get())

    def on_mode(self):
        self.follow.set(default_follow(self.mode.get()))  # each mode starts from its own default
        self.refresh_prompt()
        self.status.config(text=f"Mode: {self.mode.get()}")

    def select_target(self, name):
        idx = self.files.index(name)
        self.listbox.selection_set(idx)
        self.prompt_kind = "file"
        self.set_prompt(PROMPT_TEMPLATE.format(name=name))

    def on_select(self, _event):
        sel = self.listbox.curselection()
        if sel:
            self.select_target(self.files[sel[0]])

    def use_url(self):
        url = self.url.get().strip()
        if not url:
            return
        if "://" not in url:
            url = "http://" + url
        self.last_url = url
        self.prompt_kind = "url"
        self.set_prompt(WEB_PROMPTS[self.mode.get()].format(url=url))
        self.status.config(text=f"Web prompt set ({self.mode.get()})")

    def clear_files(self):
        """Clears the list only. Files stay in the challenges folder."""
        self.files.clear()
        self.listbox.delete(0, "end")

    # ---- running the agent ----
    def set_omni(self, text, ok=None):
        """Header indicator for OmniRoute: green when it answers, red when it does not, grey while working."""
        self.omni_label.config(text=f"OmniRoute: {text}", fg=GOOD if ok else (BAD if ok is False else MUTED))

    def startup_omniroute(self):
        """At start-up: start OmniRoute if the setting is on, otherwise only show whether it is running."""
        if self.cfg.get("start_omniroute", True):
            self.check_omniroute()
            return
        if omniroute_launcher is None:
            self.set_omni("launcher missing", False)
            return

        def work():
            up = omniroute_launcher.is_up()
            self.after(0, lambda: self.set_omni("running" if up else "off (auto-start is off)", True if up else None))

        threading.Thread(target=work, daemon=True).start()

    def apply_font(self):
        self.log.config(font=("Consolas", int(self.cfg.get("log_font_size", 10))))

    def open_settings(self):
        if app_settings is None:
            messagebox.showerror("Settings", "settings.py could not be imported.", parent=self)
            return
        SettingsWindow(self)

    def apply_settings(self, new):
        self.cfg = new
        self.apply_font()
        self.status.config(text="Settings saved. Tool and agent settings apply to the next run.")

    def confirm_host(self, prompt):
        """Before a web run: ask once per new host whether the user owns it or has permission."""
        if not self.cfg.get("confirm_new_hosts", True):
            return True
        trusted = set(self.cfg.get("trusted_hosts", []))
        for url in dict.fromkeys(re.findall(r"https?://[^\s\"'<>]+", prompt)):
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if not host or host in ("localhost", "127.0.0.1", "::1") or host in trusted:
                continue
            if not messagebox.askyesno(
                    "Permission check",
                    f"This run will send requests to:\n\n{host}\n\nDo you own it, or have permission to test it?",
                    parent=self):
                return False
            if app_settings and messagebox.askyesno(
                    "Permission check", f"Remember {host} as trusted?\n(You can edit the list in Settings.)",
                    parent=self):
                trusted.add(host)
                self.cfg = app_settings.save({**self.cfg, "trusted_hosts": sorted(trusted)})
        return True

    def open_last_report(self):
        if self.last_report and Path(self.last_report).exists():
            os.startfile(self.last_report) if os.name == "nt" else subprocess.Popen(["xdg-open", self.last_report])
        else:
            self.open_reports()  # no report from this window yet: open the folder

    def check_omniroute(self, then=None):
        """Make sure OmniRoute is running (start it if not) without freezing the window."""
        if omniroute_launcher is None:
            self.set_omni("launcher missing", False)
            if then:
                then(False)
            return
        self.set_omni("checking...")

        def work():
            ok, msg = omniroute_launcher.ensure_running(
                report=lambda m: self.after(0, lambda: self.set_omni("starting...")))
            self.after(0, lambda: self._omni_done(ok, msg, then))

        threading.Thread(target=work, daemon=True).start()

    def _omni_done(self, ok, msg, then):
        self.set_omni("running" if ok else "not running", ok)
        if not ok:
            self.add_log(f"[omniroute] {msg}\n")
        if then:
            then(ok)

    def run(self):
        prompt = self.prompt.get().strip()
        if not prompt or self.proc:
            return
        if not self.confirm_host(prompt):
            self.status.config(text="Run cancelled")
            return
        if (omniroute_launcher is None or omniroute_launcher.is_up()
                or not self.cfg.get("start_omniroute", True)):
            self._start_run(prompt)
            return
        # OmniRoute is down: start it first, then run.
        self.run_btn.config(state="disabled")
        self.status.config(text="Starting OmniRoute...")

        def after_check(ok):
            self.run_btn.config(state="normal")
            if ok:
                self._start_run(prompt)
            else:
                self.status.config(text="OmniRoute not running")
                if messagebox.askyesno("OmniRoute", "OmniRoute could not be started. Run anyway?", parent=self):
                    self._start_run(prompt)

        self.check_omniroute(then=after_check)

    def _start_run(self, prompt):
        if self.cfg.get("clear_log_on_run", True):
            self.log.delete("1.0", "end")
        else:
            self.log.insert("end", "\n" + "-" * 60 + "\n")
        self.last_report = None
        self.run_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status.config(text="Running...")
        self.stopped = False
        self.max_steps = 20
        self.bar.config(maximum=self.max_steps, value=0)
        self.progress_label.config(text="Starting...")
        self.run_started = time.time()
        cmd = [sys.executable, "-u", str(HERE / "agent.py"), prompt]
        self.proc = subprocess.Popen(
            cmd, cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            start_new_session=(os.name != "nt"),  # lets Stop kill the whole process group on Linux/macOS
        )
        threading.Thread(target=self.reader, daemon=True).start()
        self.tick()

    def tick(self):
        """Update the elapsed-time label once a second while a run is going."""
        if self.proc and self.run_started:
            secs = int(time.time() - self.run_started)
            self.elapsed_label.config(text=f"{secs // 60}:{secs % 60:02d}")
            self.after(1000, self.tick)

    def update_progress(self, line):
        """Read the agent's own step lines: '[steps] max N', '[step N] running tool(...)', '[N] tool -> ...'."""
        m = re.match(r"\[steps\] max (\d+)", line)
        if m:
            self.max_steps = int(m.group(1))
            self.bar.config(maximum=self.max_steps)
            return
        m = re.match(r"\[step (\d+)\] running (.+)", line)
        if m:
            step = int(m.group(1))
            self.bar.config(value=step - 1)
            self.progress_label.config(text=f"Step {step}/{self.max_steps}  running {m.group(2).strip()[:90]}")
            return
        m = re.match(r"\[(\d+)\] (\w+)", line)
        if m:
            step = int(m.group(1))
            self.bar.config(value=step)
            self.progress_label.config(text=f"Step {step}/{self.max_steps}  finished {m.group(2)}")

    def reader(self):
        for line in self.proc.stdout:
            self.queue.put(line)
        self.queue.put(None)

    def pump(self):
        try:
            while True:
                item = self.queue.get_nowait()
                if item is None:
                    code = self.proc.wait()
                    self.proc = None
                    self.run_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    if self.stopped:
                        self.status.config(text="Stopped")
                        self.progress_label.config(text="Stopped")
                    else:
                        self.status.config(text=f"Finished (exit {code})")
                        self.progress_label.config(text="Done" if code == 0 else f"Ended with exit {code}")
                        if code == 0:
                            self.bar.config(value=self.max_steps)
                        if self.cfg.get("open_report_when_done") and self.last_report:
                            self.open_last_report()
                else:
                    self.add_log(item)
                    self.update_progress(item)
                    self.log.see("end")
        except queue.Empty:
            pass
        self.after(100, self.pump)

    def stop(self):
        if self.proc:
            self.stopped = True
            self.status.config(text="Stopping...")
            kill_tree(self.proc)  # also ends WSL, npx and Electron children, not just agent.py

    def on_close(self):
        if self.proc:
            kill_tree(self.proc)
        if self.cfg.get("stop_omniroute_on_close") and omniroute_launcher is not None:
            omniroute_launcher.stop_started()  # only stops a copy this window started
        self.destroy()

    def _open(self, folder):
        folder.mkdir(exist_ok=True)
        os.startfile(folder) if os.name == "nt" else subprocess.Popen(["xdg-open", str(folder)])

    def open_output(self):
        self._open(OUTPUT)

    def open_challenges(self):
        self._open(CHALLENGES)

    def open_reports(self):
        REPORTS.mkdir(parents=True, exist_ok=True)
        self._open(REPORTS)


class SettingsWindow(tk.Toplevel):
    """Settings dialog. Saved to runner/settings.json by settings.py; the agent reads that file at each run."""

    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        self.title("Settings")
        self.configure(bg=BG)
        self.geometry("580x700")
        self.minsize(480, 420)
        self.transient(parent)
        self.vars = {}
        self.tool_vars = {}

        # Buttons first, so they stay visible below the scrolling area.
        buttons = tk.Frame(self, bg=BG, padx=18, pady=10)
        buttons.pack(side="bottom", fill="x")
        make_button(buttons, "Reset to defaults", self.reset).pack(side="left")
        make_button(buttons, "Save", self.save, primary=True).pack(side="right")
        make_button(buttons, "Cancel", self.destroy).pack(side="right", padx=(0, 8))

        canvas = tk.Canvas(self, bg=BG, highlightthickness=0)
        scroll = tk.Scrollbar(self, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        body = tk.Frame(canvas, bg=BG, padx=18, pady=6)
        window = canvas.create_window((0, 0), window=body, anchor="nw")
        body.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(window, width=e.width))
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))
        self.bind("<Destroy>", lambda e: canvas.unbind_all("<MouseWheel>") if e.widget is self else None)

        def section(title):
            return make_section(body, title)

        def check(key, text):
            var = tk.BooleanVar()
            self.vars[key] = var
            tk.Checkbutton(body, text=text, variable=var, bg=BG, fg=TEXT, selectcolor=FIELD,
                           activebackground=BG, activeforeground=TEXT, anchor="w", font=UI_FONT).pack(fill="x")

        def spin(key, text, low, high):
            row = tk.Frame(body, bg=BG)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=text, bg=BG, fg=TEXT).pack(side="left")
            var = tk.StringVar()
            self.vars[key] = var
            tk.Spinbox(row, from_=low, to=high, width=5, textvariable=var, bg=FIELD, fg=TEXT,
                       buttonbackground=PANEL, insertbackground=TEXT, relief="flat").pack(side="right")

        section("Start-up")
        check("start_omniroute", "Start OmniRoute when the window opens")
        check("stop_omniroute_on_close", "Stop OmniRoute when the window closes (only if this window started it)")
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x", pady=(4, 0))
        tk.Label(row, text="Starting mode", bg=BG, fg=TEXT).pack(side="left")
        self.mode_box = ttk.Combobox(row, state="readonly", width=22, values=[label for label, _ in MODES])
        self.mode_box.pack(side="right")

        section("Runs")
        check("clear_log_on_run", "Clear the output before each run")
        check("open_report_when_done", "Open the report when a run finishes")
        spin("log_font_size", "Output font size", 7, 20)

        section("Tools the agent may use (applies to the next run)")
        for key, label, _ in app_settings.TOOL_GROUPS:
            var = tk.BooleanVar()
            self.tool_vars[key] = var
            tk.Checkbutton(body, text=label, variable=var, bg=BG, fg=TEXT, selectcolor=FIELD,
                           activebackground=BG, activeforeground=TEXT, anchor="w", font=UI_FONT).pack(fill="x")

        section("Agent")
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x", pady=2)
        tk.Label(row, text="Model or combo", bg=BG, fg=TEXT).pack(side="left")
        make_button(row, "Refresh list", self.refresh_models).pack(side="right")
        self.model_box = ttk.Combobox(row, width=24)
        self.model_box.pack(side="right", padx=(0, 8))
        tk.Label(body, text="Empty = the built-in list in agent.py. Your choice is tried first, the built-in list is the fallback.",
                 bg=BG, fg=MUTED, font=("Segoe UI", 9), anchor="w", wraplength=500, justify="left").pack(fill="x")
        spin("max_steps", "Maximum steps per run", 3, 100)
        spin("max_hosts", "Maximum hosts a web run may reach (redirects included)", 1, 20)

        section("Safety")
        check("confirm_new_hosts", "Ask 'do you own it or have permission?' before a web run on a new host")
        tk.Label(body, text="Trusted hosts (no question asked):", bg=BG, fg=TEXT, anchor="w").pack(fill="x", pady=(6, 2))
        self.hosts = tk.Listbox(body, height=4, exportselection=False, font=MONO_FONT, activestyle="none")
        self.hosts.pack(fill="x")
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x", pady=(4, 8))
        self.new_host = tk.Entry(row, font=UI_FONT)
        self.new_host.pack(side="left", fill="x", expand=True, ipady=4)
        make_button(row, "Add", self.add_host).pack(side="left", padx=(6, 0))
        make_button(row, "Remove selected", self.remove_host).pack(side="left", padx=(6, 0))

        self.populate(parent.cfg)

    # ---- values in and out ----
    def populate(self, values):
        for key, var in self.vars.items():
            if isinstance(var, tk.BooleanVar):
                var.set(bool(values.get(key, False)))
            else:
                var.set(str(values.get(key, "")))
        off = set(values.get("disabled_tools", []))
        for key, var in self.tool_vars.items():
            var.set(key not in off)  # checked = the tool is on
        self.mode_box.set(next((l for l, k in MODES if k == values.get("default_mode", "ctf")), MODES[0][0]))
        self.model_box.set(values.get("model", ""))
        self.hosts.delete(0, "end")
        for host in values.get("trusted_hosts", []):
            self.hosts.insert("end", host)

    def collect(self):
        data = {}
        for key, var in self.vars.items():
            data[key] = var.get()
        data["disabled_tools"] = [k for k, v in self.tool_vars.items() if not v.get()]
        data["default_mode"] = next((k for l, k in MODES if l == self.mode_box.get()), "ctf")
        data["model"] = self.model_box.get().strip()
        data["trusted_hosts"] = list(self.hosts.get(0, "end"))
        return data

    def reset(self):
        self.populate(app_settings.DEFAULTS)  # not saved until Save is pressed

    def save(self):
        new = app_settings.save(self.collect())  # validates and clamps every value
        self.parent.apply_settings(new)
        self.destroy()

    # ---- helpers ----
    def add_host(self):
        host = urllib.parse.urlsplit(self.new_host.get().strip() if "://" in self.new_host.get()
                                     else "//" + self.new_host.get().strip()).hostname
        if host and host.lower() not in self.hosts.get(0, "end"):
            self.hosts.insert("end", host.lower())
        self.new_host.delete(0, "end")

    def remove_host(self):
        for i in reversed(self.hosts.curselection()):
            self.hosts.delete(i)

    def refresh_models(self):
        if omniroute_launcher is None:
            return

        def work():
            try:
                models = omniroute_launcher.list_models()
                self.after(0, lambda: self.model_box.config(values=models))
                self.after(0, lambda: self.parent.status.config(text=f"{len(models)} models from OmniRoute"))
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror(
                    "Model list", f"Could not read the model list from OmniRoute:\n{exc}", parent=self))

        threading.Thread(target=work, daemon=True).start()


class C2ToolsWindow(tk.Toplevel):
    """Caldera/Sliver controls for the user's own lab, gated by a session checkbox.

    The agent (agent.py) has read-only access to list_adversaries/list_operations and
    list_sessions/list_jobs/list_implants, and can *request* a state-changing action
    (start an operation, start a listener, generate an implant) -- but a request only
    gets queued (see c2_queue.py). It never executes until approved below. The checkbox
    controls what this window itself will run; it resets to unchecked every time this
    window opens and is never saved to disk. Approving or denying a queued request also
    requires the checkbox, and still pops its own confirmation dialog naming exactly what
    will run. The buttons in the Caldera/Sliver panels below call the same functions
    directly (for the human operator's own use), also behind the checkbox and a dialog.
    """

    def __init__(self, parent):
        super().__init__(parent)
        self.title("C2 Lab Tools -- Caldera / Sliver")
        self.geometry("640x700")
        self.enabled = tk.BooleanVar(value=False)
        self.controls = []  # widgets toggled by the checkbox
        self._pending = []  # last loaded list of pending requests

        warn = ("These act on your own lab Caldera/Sliver servers only (see ADVERSARY_LAB.md).\n"
                "The CTF agent can only queue a request below; it cannot approve or run one.")
        tk.Label(self, text=warn, fg=BAD, justify="left", wraplength=600).pack(
            fill="x", padx=10, pady=(10, 4))

        tk.Checkbutton(
            self, text="I own this lab and want to enable these controls for this window",
            variable=self.enabled, command=self.on_toggle,
        ).pack(anchor="w", padx=10, pady=4)

        self._build_pending(self)

        nb = tk.Frame(self)
        nb.pack(fill="both", expand=True, padx=10, pady=4)
        self._build_caldera(nb)
        self._build_sliver(nb)

        self.output = scrolledtext.ScrolledText(self, font=("Consolas", 9), height=8, wrap="word")
        self.output.pack(fill="both", expand=True, padx=10, pady=(4, 10))

        self.on_toggle()  # start disabled
        self.refresh_pending()
        self._poll_pending()

    # ---- layout helpers ----
    def _track(self, widget):
        self.controls.append(widget)
        return widget

    def _build_pending(self, parent):
        box = tk.LabelFrame(parent, text="Pending agent requests (require your approval)", padx=8, pady=6)
        box.pack(fill="x", padx=10, pady=(0, 4))
        self.pending_list = tk.Listbox(box, height=4, font=("Consolas", 9))
        self.pending_list.pack(fill="x")
        row = tk.Frame(box)
        row.pack(fill="x", pady=(4, 0))
        tk.Button(row, text="Refresh", command=self.refresh_pending).pack(side="left")
        self._track(tk.Button(row, text="Approve selected", command=lambda: self.resolve_selected(True))).pack(side="left", padx=6)
        self._track(tk.Button(row, text="Deny selected", command=lambda: self.resolve_selected(False))).pack(side="left")

    def refresh_pending(self):
        self.pending_list.delete(0, "end")
        if c2_queue is None:
            self._pending = []
            self.pending_list.insert("end", "c2_queue could not be imported.")
            return
        self._pending = c2_queue.list_requests(status="pending")
        if not self._pending:
            self.pending_list.insert("end", "(no pending requests)")
            return
        for r in self._pending:
            self.pending_list.insert(
                "end", f"{r['id']}  {r['kind']}  {r['args']}  -- from: {r['context'][:60]!r}")

    def _poll_pending(self):
        self.refresh_pending()
        self.after(5000, self._poll_pending)

    def resolve_selected(self, approve):
        sel = self.pending_list.curselection()
        if not sel or not self._pending or sel[0] >= len(self._pending):
            self.log("ERROR: select a pending request first.")
            return
        entry = self._pending[sel[0]]
        verb = "Approve" if approve else "Deny"
        if not self.confirm(f"{verb} {entry['kind']} request {entry['args']}\nfrom: {entry['context'][:200]!r}?"):
            self.log("Cancelled.")
            return

        def work():
            try:
                result = c2_queue.resolve(entry["id"], approve)
                self.after(0, lambda: (self.log(f"{verb}d {entry['id']}: {result}"), self.refresh_pending()))
            except Exception as exc:
                self.after(0, lambda: self.log(f"ERROR resolving {entry['id']}: {exc}"))

        threading.Thread(target=work, daemon=True).start()

    def _build_caldera(self, parent):
        box = tk.LabelFrame(parent, text="Caldera", padx=8, pady=6)
        box.pack(fill="x", pady=(0, 8))
        row = tk.Frame(box)
        row.pack(fill="x")
        self._track(tk.Button(row, text="List adversaries", command=self.caldera_list_adversaries)).pack(side="left")
        self._track(tk.Button(row, text="List operations", command=self.caldera_list_operations)).pack(side="left", padx=6)

        row2 = tk.Frame(box)
        row2.pack(fill="x", pady=(6, 0))
        tk.Label(row2, text="Operation name:").pack(side="left")
        self.op_name = self._track(tk.Entry(row2, width=14))
        self.op_name.pack(side="left", padx=4)
        tk.Label(row2, text="Adversary id:").pack(side="left")
        self.op_adversary = self._track(tk.Entry(row2, width=20))
        self.op_adversary.pack(side="left", padx=4)
        self._track(tk.Button(row2, text="Start operation", command=self.caldera_start_operation)).pack(side="left", padx=6)

    def _build_sliver(self, parent):
        box = tk.LabelFrame(parent, text="Sliver", padx=8, pady=6)
        box.pack(fill="x")
        row = tk.Frame(box)
        row.pack(fill="x")
        self._track(tk.Button(row, text="List sessions", command=self.sliver_list_sessions)).pack(side="left")
        self._track(tk.Button(row, text="List jobs", command=self.sliver_list_jobs)).pack(side="left", padx=6)
        self._track(tk.Button(row, text="List implants", command=self.sliver_list_implants)).pack(side="left")

        row2 = tk.Frame(box)
        row2.pack(fill="x", pady=(6, 0))
        tk.Label(row2, text="Listener kind:").pack(side="left")
        self.listener_kind = self._track(tk.Entry(row2, width=8))
        self.listener_kind.insert(0, "mtls")
        self.listener_kind.pack(side="left", padx=4)
        tk.Label(row2, text="lhost:").pack(side="left")
        self.listener_host = self._track(tk.Entry(row2, width=12))
        self.listener_host.insert(0, "127.0.0.1")
        self.listener_host.pack(side="left", padx=4)
        tk.Label(row2, text="lport:").pack(side="left")
        self.listener_port = self._track(tk.Entry(row2, width=8))
        self.listener_port.pack(side="left", padx=4)
        self._track(tk.Button(row2, text="Start listener", command=self.sliver_start_listener)).pack(side="left", padx=6)

        row3 = tk.Frame(box)
        row3.pack(fill="x", pady=(6, 0))
        tk.Label(row3, text="Name:").pack(side="left")
        self.implant_name = self._track(tk.Entry(row3, width=10))
        self.implant_name.pack(side="left", padx=4)
        tk.Label(row3, text="OS:").pack(side="left")
        self.implant_os = self._track(tk.Entry(row3, width=8))
        self.implant_os.insert(0, "linux")
        self.implant_os.pack(side="left", padx=4)
        tk.Label(row3, text="Arch:").pack(side="left")
        self.implant_arch = self._track(tk.Entry(row3, width=8))
        self.implant_arch.insert(0, "amd64")
        self.implant_arch.pack(side="left", padx=4)
        tk.Label(row3, text="C2 URL:").pack(side="left")
        self.implant_c2url = self._track(tk.Entry(row3, width=18))
        self.implant_c2url.insert(0, "mtls://127.0.0.1:8888")
        self.implant_c2url.pack(side="left", padx=4)
        self._track(tk.Button(row3, text="Generate implant", command=self.sliver_generate_implant)).pack(side="left", padx=6)

    def on_toggle(self):
        state = "normal" if self.enabled.get() else "disabled"
        for w in self.controls:
            w.config(state=state)

    # ---- output / async plumbing ----
    def log(self, text):
        self.output.insert("end", text.rstrip() + "\n")
        self.output.see("end")

    def run_async(self, fn, label):
        self.log(f"--- {label} ---")

        def work():
            try:
                result = fn()
                self.after(0, lambda: self.log(str(result)))
            except Exception as exc:
                self.after(0, lambda: self.log(f"ERROR: {exc}"))

        threading.Thread(target=work, daemon=True).start()

    def confirm(self, summary):
        return messagebox.askyesno(
            "Confirm C2 action",
            f"{summary}\n\nThis changes state on your lab server. Continue?",
            parent=self,
        )

    # ---- Caldera actions ----
    def caldera_list_adversaries(self):
        if caldera_client is None:
            self.log("ERROR: caldera_client could not be imported.")
            return
        self.run_async(caldera_client.list_adversaries, "Caldera: list adversaries")

    def caldera_list_operations(self):
        if caldera_client is None:
            self.log("ERROR: caldera_client could not be imported.")
            return
        self.run_async(caldera_client.list_operations, "Caldera: list operations")

    def caldera_start_operation(self):
        if caldera_client is None:
            self.log("ERROR: caldera_client could not be imported.")
            return
        name = self.op_name.get().strip()
        adversary = self.op_adversary.get().strip()
        if not name or not adversary:
            self.log("ERROR: operation name and adversary id are both required.")
            return
        if not self.confirm(f"Start Caldera operation {name!r} against adversary {adversary!r}?"):
            self.log("Cancelled.")
            return
        self.run_async(lambda: caldera_client.create_operation(name, adversary), f"Caldera: start operation {name}")

    # ---- Sliver actions ----
    def sliver_list_sessions(self):
        if sliver_client is None:
            self.log("ERROR: sliver_client could not be imported.")
            return
        self.run_async(sliver_client.list_sessions, "Sliver: list sessions")

    def sliver_list_jobs(self):
        if sliver_client is None:
            self.log("ERROR: sliver_client could not be imported.")
            return
        self.run_async(sliver_client.list_jobs, "Sliver: list jobs")

    def sliver_list_implants(self):
        if sliver_client is None:
            self.log("ERROR: sliver_client could not be imported.")
            return
        self.run_async(sliver_client.list_implants, "Sliver: list implants")

    def sliver_start_listener(self):
        if sliver_client is None:
            self.log("ERROR: sliver_client could not be imported.")
            return
        kind = self.listener_kind.get().strip() or "mtls"
        host = self.listener_host.get().strip() or "127.0.0.1"
        port_text = self.listener_port.get().strip()
        port = int(port_text) if port_text else None
        if not self.confirm(f"Start Sliver {kind} listener on {host}" + (f":{port}" if port else "") + "?"):
            self.log("Cancelled.")
            return
        self.run_async(
            lambda: sliver_client.start_listener(kind, lhost=host, lport=port, confirm=True),
            f"Sliver: start {kind} listener on {host}",
        )

    def sliver_generate_implant(self):
        if sliver_client is None:
            self.log("ERROR: sliver_client could not be imported.")
            return
        name = self.implant_name.get().strip()
        os_name = self.implant_os.get().strip()
        arch = self.implant_arch.get().strip()
        c2_url = self.implant_c2url.get().strip()
        if not all((name, os_name, arch, c2_url)):
            self.log("ERROR: name, OS, arch and C2 URL are all required.")
            return
        if not self.confirm(f"Generate implant {name!r} for {os_name}/{arch} calling back to {c2_url}?"):
            self.log("Cancelled.")
            return
        self.run_async(
            lambda: sliver_client.generate_implant(name, os_name, arch, c2_url, confirm=True),
            f"Sliver: generate implant {name}",
        )


if __name__ == "__main__":
    # Launched without a console (pythonw or the exe), so show a startup crash in a dialog.
    try:
        AgentGUI().mainloop()
    except Exception:
        import traceback
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("CTF Agent could not start", traceback.format_exc()[-1500:])
        raise
