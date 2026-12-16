' ZEUS cockpit launcher: double-click to open the app, no console window.
Option Explicit
Dim shell, fso, here, py, pyw, cmd
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
here = fso.GetParentFolderName(WScript.ScriptFullName)

pyw = ""
If fso.FileExists(here & "\.venv\Scripts\pythonw.exe") Then
  pyw = here & "\.venv\Scripts\pythonw.exe"
ElseIf fso.FileExists(here & "\.venv\Scripts\python.exe") Then
  pyw = here & "\.venv\Scripts\python.exe"
Else
  On Error Resume Next
  pyw = shell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Programs\Python\Python314\pythonw.exe"
  If Not fso.FileExists(pyw) Then
    Dim probe
    probe = ""
    On Error Resume Next
    probe = shell.RegRead("HKCU\Software\Python\PythonCore\3.14\InstallPath\Executable")
    If Err.Number = 0 And fso.FileExists(probe) Then
      pyw = Replace(probe, "python.exe", "pythonw.exe")
    End If
    Err.Clear
    On Error GoTo 0
  End If
End If

If pyw = "" Or Not fso.FileExists(pyw) Then
  MsgBox "Python 3 was not found. Install Python 3.14 with PySide6, then run Zeus.bat.", 16, "ZEUS"
  WScript.Quit 1
End If

cmd = """" & pyw & """ -m zeus"
shell.CurrentDirectory = here
shell.Run cmd, 0, False
