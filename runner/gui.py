"""Simple window for the CTF agent, so you don't have to use cmd.

Drop challenge files onto the window (or use Browse). They are copied into
../challenges and the prompt is filled in for you. Needs: pip install tkinterdnd2
(without it the window still works, just without drag and drop).

Run with:  python gui.py   (or double-click run_gui.bat)
"""
import os
import queue
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, scrolledtext

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    BaseTk = TkinterDnD.Tk
    HAS_DND = True
except ImportError:
    BaseTk = tk.Tk
    HAS_DND = False

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parent / "output"
CHALLENGES = HERE.parent / "challenges"
REPORTS = HERE.parent / "writeups" / "runs"
PROMPT_TEMPLATE = "The challenge is {name}. Find the flag. Use the tools and report it when found."
DEFAULT_PROMPT = PROMPT_TEMPLATE.format(name="ch15.exe")
WEB_PROMPT_TEMPLATE = "The challenge is a web challenge at {url}. Find the flag. Use http_fetch and cypress_inspect on that site and report it when found."


class AgentGUI(BaseTk):
    def __init__(self):
        super().__init__()
        self.title("CTF Agent")
        self.geometry("820x680")
        self.queue = queue.Queue()
        self.proc = None
        self.files = []  # names inside the challenges folder, in the order they were added

        # Drop zone
        zone_text = ("Drop challenge files or folders here" if HAS_DND
                     else "Drag and drop unavailable (pip install tkinterdnd2). Use Browse.")
        self.drop = tk.Label(self, text=zone_text, relief="groove", bd=2, height=4,
                             font=("Segoe UI", 11), bg="#f3f3f3")
        self.drop.pack(fill="x", padx=10, pady=(10, 4))
        if HAS_DND:
            for w in (self.drop, self):
                w.drop_target_register(DND_FILES)
                w.dnd_bind("<<Drop>>", self.on_drop)
                w.dnd_bind("<<DropEnter>>", lambda e: self.drop.config(bg="#d9ecff"))
                w.dnd_bind("<<DropLeave>>", lambda e: self.drop.config(bg="#f3f3f3"))

        # File list
        mid = tk.Frame(self, padx=10)
        mid.pack(fill="x")
        self.listbox = tk.Listbox(mid, height=4, exportselection=False, font=("Consolas", 10))
        self.listbox.pack(side="left", fill="x", expand=True)
        self.listbox.bind("<<ListboxSelect>>", self.on_select)
        side = tk.Frame(mid)
        side.pack(side="left", padx=6)
        tk.Button(side, text="Browse...", width=12, command=self.browse).pack(pady=1)
        tk.Button(side, text="Clear list", width=12, command=self.clear_files).pack(pady=1)
        tk.Label(self, text="Click a file to make it the main target.", anchor="w",
                 fg="#666").pack(fill="x", padx=10)

        # Web challenge URL
        urlrow = tk.Frame(self, padx=10, pady=4)
        urlrow.pack(fill="x")
        tk.Label(urlrow, text="Web URL:").pack(side="left")
        self.url = tk.Entry(urlrow, font=("Segoe UI", 10))
        self.url.pack(side="left", fill="x", expand=True, padx=8)
        self.url.bind("<Return>", lambda e: self.use_url())
        tk.Button(urlrow, text="Use URL", width=12, command=self.use_url).pack(side="left")

        # Prompt and run controls
        top = tk.Frame(self, padx=10, pady=8)
        top.pack(fill="x")
        tk.Label(top, text="Prompt:").pack(side="left")
        self.prompt = tk.Entry(top, font=("Segoe UI", 10))
        self.prompt.insert(0, DEFAULT_PROMPT)
        self.prompt.pack(side="left", fill="x", expand=True, padx=8)
        self.run_btn = tk.Button(top, text="Run", width=10, command=self.run)
        self.run_btn.pack(side="left")
        self.stop_btn = tk.Button(top, text="Stop", width=8, command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=4)

        self.log = scrolledtext.ScrolledText(self, font=("Consolas", 10), wrap="word")
        self.log.pack(fill="both", expand=True, padx=10)

        bottom = tk.Frame(self, padx=10, pady=8)
        bottom.pack(fill="x")
        tk.Button(bottom, text="Clear", command=lambda: self.log.delete("1.0", "end")).pack(side="left")
        tk.Button(bottom, text="Open output folder", command=self.open_output).pack(side="left", padx=6)
        tk.Button(bottom, text="Open challenges folder", command=self.open_challenges).pack(side="left")
        tk.Button(bottom, text="Open reports", command=self.open_reports).pack(side="left", padx=6)
        self.status = tk.Label(bottom, text="Ready", anchor="w")
        self.status.pack(side="left", padx=10)

        self.after(100, self.pump)

    # ---- file handling ----
    def on_drop(self, event):
        self.drop.config(bg="#f3f3f3")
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

    def select_target(self, name):
        idx = self.files.index(name)
        self.listbox.selection_set(idx)
        self.prompt.delete(0, "end")
        self.prompt.insert(0, PROMPT_TEMPLATE.format(name=name))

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
        self.prompt.delete(0, "end")
        self.prompt.insert(0, WEB_PROMPT_TEMPLATE.format(url=url))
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
                    self.log.insert("end", item)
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


if __name__ == "__main__":
    AgentGUI().mainloop()