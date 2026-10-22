"""Simple window for the CTF agent, so you don't have to use cmd.

Run with:  python gui.py   (or double-click run_gui.bat)
"""
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import scrolledtext

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parent / "output"
DEFAULT_PROMPT = "The challenge is ch15.exe. Find the flag. Use the tools and report it when found."


class AgentGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CTF Agent")
        self.geometry("820x600")
        self.queue = queue.Queue()
        self.proc = None

        top = tk.Frame(self, padx=10, pady=10)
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
        self.status = tk.Label(bottom, text="Ready", anchor="w")
        self.status.pack(side="left", padx=10)

        self.after(100, self.pump)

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

    def open_output(self):
        OUTPUT.mkdir(exist_ok=True)
        os.startfile(OUTPUT) if os.name == "nt" else subprocess.Popen(["xdg-open", str(OUTPUT)])


if __name__ == "__main__":
    AgentGUI().mainloop()
