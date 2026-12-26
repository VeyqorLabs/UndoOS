[Setup]
AppId=VeyqorLabs.UndoOS
AppName=UndoOS
AppVersion=0.1.2
AppPublisher=VEYQOR
DefaultDirName={localappdata}\Programs\UndoOS
PrivilegesRequired=lowest
OutputDir=installer
OutputBaseFilename=UndoOS-Setup-0.1.2
UninstallDisplayIcon={app}\UndoOS.exe
Compression=lzma2
SolidCompression=yes
[Files]
Source: "dist\UndoOS\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "LICENSE"; DestDir: "{app}"
[Icons]
Name: "{userprograms}\UndoOS"; Filename: "{app}\UndoOS.exe"
