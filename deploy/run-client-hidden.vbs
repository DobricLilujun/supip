Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
projectDir = fso.GetParentFolderName(scriptDir)

WshShell.CurrentDirectory = projectDir

venvPythonw = projectDir & "\.venv\Scripts\pythonw.exe"
If fso.FileExists(venvPythonw) Then
    pythonCmd = """" & venvPythonw & """"
Else
    pythonCmd = "pythonw"
End If

WshShell.Run pythonCmd & " -m supip.client -c config\client.json", 0, False
