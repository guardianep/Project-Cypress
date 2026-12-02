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
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext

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

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parent / "output"
CHALLENGES = HERE.parent / "challenges"
REPORTS = HERE.parent / "writeups" / "runs"
PROMPT_TEMPLATE = "The challenge is {name}. Find the flag. Use the tools and report it when found."
DEFAULT_PROMPT = PROMPT_TEMPLATE.format(name="ch15.exe")
WEB_PROMPT_TEMPLATE = "The challenge is a web challenge at {url}. Find the flag. Use http_fetch and cypress_inspect on that site and report it when found."


MODES = [("CTF flag hunt", "ctf"), ("Passive recon", "recon"), ("Blue team", "blue"), ("Red team (analysis)", "red")]
MODE_TAG = re.compile(r"^\[mode:\s*\w+\]\s*")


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
    """A small muted heading above a group of controls."""
    wrap = tk.Frame(parent, bg=BG)
    wrap.pack(fill="x", pady=(10, 0))
    tk.Label(wrap, text=title.upper(), bg=BG, fg=MUTED, font=("Segoe UI Semibold", 8)).pack(anchor="w", pady=(0, 4))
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
        self.queue = queue.Queue()
        self.proc = None
        self.files = []  # names inside the challenges folder, in the order they were added

        outer = tk.Frame(self, bg=BG, padx=18, pady=14)
        outer.pack(fill="both", expand=True)

        header = tk.Frame(outer, bg=BG)
        header.pack(fill="x")
        tk.Label(header, text="CTF Agent", bg=BG, fg=TEXT, font=("Segoe UI Semibold", 16)).pack(side="left")
        self.status = tk.Label(header, text="Ready", bg=BG, fg=MUTED, anchor="e")
        self.status.pack(side="right")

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
        make_section(outer, "Mode")
        modes = tk.Frame(outer, bg=BG)
        modes.pack(fill="x")
        self.mode = tk.StringVar(value="ctf")
        for label, key in MODES:
            tk.Radiobutton(modes, text=label, value=key, variable=self.mode, indicatoron=False,
                           bg=PANEL, fg=TEXT, selectcolor=ACCENT_DIM, activebackground=BORDER,
                           activeforeground=TEXT, relief="flat", bd=0, padx=14, pady=6, cursor="hand2",
                           font=UI_FONT, command=self.apply_mode).pack(side="left", padx=(0, 4))

        # Prompt and run controls
        make_section(outer, "Prompt")
        top = tk.Frame(outer, bg=BG)
        top.pack(fill="x")
        self.prompt = tk.Entry(top, font=UI_FONT)
        self.prompt.insert(0, DEFAULT_PROMPT)
        self.prompt.pack(side="left", fill="x", expand=True, ipady=6)
        self.run_btn = make_button(top, "Run", self.run, primary=True, width=8)
        self.run_btn.pack(side="left", padx=(10, 0))
        self.stop_btn = make_button(top, "Stop", self.stop, width=6, state="disabled")
        self.stop_btn.pack(side="left", padx=(6, 0))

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
                          ("Reports", self.open_reports),
                          ("C2 Lab Tools...", self.open_c2_tools)):
            make_button(bottom, text, cmd).pack(side="left", padx=(0, 6))

        self.after(100, self.pump)

    def add_log(self, line):
        """Append one line of agent output, coloured by what it is."""
        low = line.lower()
        if line.startswith(("[mode]", "[scope]", "[web", "[recon]", "[report]", "[log]", "[target]")):
            tag = "info"
        elif line.startswith("RESULT:") and "no flag found" not in line:
            tag = "good"
        elif "refused" in low or "failed" in low or "error" in low or "no flag found" in low:
            tag = "bad"
        elif line.startswith("[") and "->" in line:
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

    def set_prompt(self, text):
        """Replace the prompt, keeping the current mode tag (ctf is the default and needs no tag)."""
        text = MODE_TAG.sub("", text)
        tag = f"[mode: {self.mode.get()}] " if self.mode.get() != "ctf" else ""
        self.prompt.delete(0, "end")
        self.prompt.insert(0, tag + text)

    def apply_mode(self):
        self.set_prompt(self.prompt.get())
        self.status.config(text=f"Mode: {self.mode.get()}")

    def select_target(self, name):
        idx = self.files.index(name)
        self.listbox.selection_set(idx)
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
        self.set_prompt(WEB_PROMPT_TEMPLATE.format(url=url))
        self.status.config(text="Web challenge prompt set")

    def clear_files(self):
        """Clears the list only. Files stay in the challenges folder."""
        self.files.clear()
        self.listbox.delete(0, "end")

    # ---- running the agent ----
    def run(self):
        prompt = self.prompt.get().strip()
        if not prompt or self.proc:
            return
        self.log.delete("1.0", "end")
        self.run_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status.config(text="Running...")
        cmd = [sys.executable, "-u", str(HERE / "agent.py"), prompt]
        self.proc = subprocess.Popen(
            cmd, cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        )
        threading.Thread(target=self.reader, daemon=True).start()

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
                    self.status.config(text=f"Finished (exit {code})")
                else:
                    self.add_log(item)
                    self.log.see("end")
        except queue.Empty:
            pass
        self.after(100, self.pump)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.status.config(text="Stopped")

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
    AgentGUI().mainloop()
