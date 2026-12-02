@echo off
rem Starts the CTF Agent window. The window starts OmniRoute itself if it is not running.
rem pythonw means no console window; use run_gui_debug.bat to see errors in a console.
start "" pythonw "%~dp0gui.py"
