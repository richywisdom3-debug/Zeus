' ZEUS cockpit launcher: double-click to open the app, no console window.
'
' Started with pythonw there is no console, so anything that goes wrong has to
' be written somewhere: both streams go to the data directory and the final exit
' code is kept. A second launch while ZEUS is already open is refused (it would
' only fight over the same database and API port) and brings the running window
' forward instead. One launch resumes: ZEUS starts listening on 127.0.0.1:8765
' again, which is how an already-open window and its conversation come back.
Option Explicit
Dim shell, fso, here, pyw, cmd, logPath, code, dataDir
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
here = fso.GetParentFolderName(WScript.ScriptFullName)

Dim existing
existing = CountZeusProcesses()
If existing > 0 Then
  ActivateZeus
  ' The window exists but may be hidden behind other apps; say so plainly.
  MsgBox "ZEUS is already running, so this second window was not started." & vbCrLf & vbCrLf & _
         "If you cannot see it, press Alt+Tab (or click the ZEUS button on the " & _
         "taskbar). Closing that window frees the API port 8765 and the database " & _
         "lock so you can start ZEUS again.", 64, "ZEUS"
  WScript.Quit 0
End If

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

dataDir = shell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\ZEUS"
If Not fso.FolderExists(dataDir) Then fso.CreateFolder dataDir
logPath = dataDir & "\zeus-launch.log"

' Quote the command (the python path may contain spaces): cmd /c "... > log 2>&1"
cmd = "cmd /s /c """"" & pyw & """ -m zeus 1>>""" & logPath & """ 2>&1"""
shell.CurrentDirectory = here
code = shell.Run(cmd, 0, True)

If code <> 0 Then
  MsgBox "ZEUS exited with code " & code & "." & vbCrLf & vbCrLf & _
         "Logs:" & vbCrLf & logPath & vbCrLf & _
         dataDir & "\zeus-app.log" & vbCrLf & _
         dataDir & "\zeus-crash.log", 16, "ZEUS did not start"
End If

Function CountZeusProcesses()
  Dim svc, list, item, count
  count = 0
  On Error Resume Next
  Set svc = GetObject("winmgmts:\\.\root\cimv2")
  Set list = svc.ExecQuery("SELECT CommandLine FROM Win32_Process WHERE Name='pythonw.exe' OR Name='python.exe'")
  For Each item In list
    If InStr(1, item.CommandLine, "-m zeus", vbTextCompare) > 0 Then count = count + 1
  Next
  On Error GoTo 0
  CountZeusProcesses = count
End Function

Sub ActivateZeus()
  ' Best effort: bring the existing window forward by its title.
  On Error Resume Next
  shell.AppActivate "ZEUS"
  Err.Clear
  On Error GoTo 0
End Sub
