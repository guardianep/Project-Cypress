// Tiny launcher: starts the CTF Agent window (runner\gui.py) with pythonw, no console.
// The window itself starts OmniRoute if it is not running. Built by build.ps1 into "CTF Agent.exe".
using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

static class Launcher
{
    // Used when the exe has been copied somewhere else (for example the Desktop).
    const string FallbackGui = @"C:\Project cypress (the merge)\The-Grand-Combination-\runner\gui.py";

    [STAThread]
    static void Main()
    {
        string here = AppDomain.CurrentDomain.BaseDirectory;
        string gui = null;
        foreach (string c in new[] { Path.Combine(here, "runner", "gui.py"), FallbackGui })
        {
            if (File.Exists(c)) { gui = c; break; }
        }
        if (gui == null)
        {
            MessageBox.Show("Could not find runner\\gui.py next to this program or at:\n" + FallbackGui,
                            "CTF Agent", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        foreach (string python in new[] { "pythonw", "pyw", "python" })
        {
            try
            {
                var psi = new ProcessStartInfo(python, "\"" + gui + "\"")
                {
                    WorkingDirectory = Path.GetDirectoryName(gui),
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                Process.Start(psi);
                return;
            }
            catch (Exception) { /* try the next name */ }
        }
        MessageBox.Show("Python was not found. Install Python 3 and make sure it is on PATH.",
                        "CTF Agent", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }
}
