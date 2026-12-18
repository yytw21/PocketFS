; PocketFS Windows installer (NSIS 3). Build with installer\build.ps1, which stages the
; files into dist\stage and passes VERSION.
Unicode True
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!define STAGE "..\dist\stage"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\PocketFS"

Name "PocketFS ${VERSION}"
OutFile "..\dist\PocketFS-Setup-${VERSION}.exe"
InstallDir "$PROGRAMFILES64\PocketFS"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
BrandingText "PocketFS ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "PocketFS"
VIAddVersionKey "FileDescription" "PocketFS 安装程序"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 yytw21, MIT License"

!define MUI_ICON "..\assets\pocketfs.ico"
!define MUI_UNICON "..\assets\pocketfs.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\pocketfs-gui.exe"
!define MUI_FINISHPAGE_RUN_TEXT "启动 PocketFS"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${STAGE}\LICENSE.txt"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
  ; Per-machine install: shortcuts go to the all-users Start menu and desktop.
  SetShellVarContext all
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "PocketFS 只支持 64 位 Windows。"
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "PocketFS" SecMain
  SectionIn RO

  ; WinFsp provides the virtual-drive driver. Install the bundled copy only when no
  ; WinFsp is present; an existing (possibly newer) installation is left alone.
  SetRegView 32
  ReadRegStr $0 HKLM "SOFTWARE\WinFsp" "InstallDir"
  SetRegView 64
  ${If} $0 == ""
    DetailPrint "正在安装 WinFsp（虚拟磁盘驱动）..."
    InitPluginsDir
    File "/oname=$PLUGINSDIR\winfsp.msi" "${STAGE}\winfsp.msi"
    ExecWait '"$SYSDIR\msiexec.exe" /i "$PLUGINSDIR\winfsp.msi" /qb /norestart' $1
    ${If} $1 != 0
    ${AndIf} $1 != 3010
      MessageBox MB_ICONSTOP "WinFsp 安装失败（错误码 $1），PocketFS 无法挂载虚拟盘。"
      Abort
    ${EndIf}
  ${Else}
    DetailPrint "已检测到 WinFsp：$0"
  ${EndIf}

  ; Running copies lock their executables.
  nsExec::Exec 'taskkill /F /IM pocketfs-gui.exe'
  nsExec::Exec 'taskkill /F /IM pocketfs-host.exe'
  Sleep 500

  SetOutPath "$INSTDIR"
  ; Left by older manual installs. A private winfsp-x64.dll can mismatch the installed
  ; driver; PocketFS loads the DLL from the WinFsp folder instead.
  Delete "$INSTDIR\winfsp-x64.dll"
  Delete "$INSTDIR\pocketfs.ico"
  File "${STAGE}\pocketfs-gui.exe"
  File "${STAGE}\pocketfs-host.exe"
  File "${STAGE}\pocketfs-agent.apk"
  File "${STAGE}\adb.exe"
  File "${STAGE}\AdbWinApi.dll"
  File "${STAGE}\AdbWinUsbApi.dll"
  File "${STAGE}\LICENSE.txt"
  File "${STAGE}\THIRD-PARTY-NOTICES.txt"

  CreateDirectory "$SMPROGRAMS\PocketFS"
  CreateShortcut "$SMPROGRAMS\PocketFS\PocketFS.lnk" "$INSTDIR\pocketfs-gui.exe"
  CreateShortcut "$SMPROGRAMS\PocketFS\卸载 PocketFS.lnk" "$INSTDIR\uninstall.exe"
  CreateShortcut "$DESKTOP\PocketFS.lnk" "$INSTDIR\pocketfs-gui.exe"

  ; Phones answer LAN discovery broadcasts from their own IP, which a stateful firewall
  ; treats as unsolicited inbound traffic: allow it for the PocketFS programs only.
  nsExec::Exec 'netsh advfirewall firewall delete rule name="PocketFS"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="PocketFS" dir=in action=allow program="$INSTDIR\pocketfs-gui.exe" enable=yes'
  nsExec::Exec 'netsh advfirewall firewall add rule name="PocketFS" dir=in action=allow program="$INSTDIR\pocketfs-host.exe" enable=yes'

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "PocketFS"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "yytw21"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "https://github.com/yytw21/PocketFS"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\pocketfs-gui.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Function un.onInit
  ; Per-machine install: shortcuts go to the all-users Start menu and desktop.
  SetShellVarContext all
  SetRegView 64
FunctionEnd

Section "Uninstall"
  nsExec::Exec 'taskkill /F /IM pocketfs-gui.exe'
  nsExec::Exec 'taskkill /F /IM pocketfs-host.exe'
  ; Only stop an adb server started from this folder; another adb keeps running.
  nsExec::Exec '"$INSTDIR\adb.exe" kill-server'
  Sleep 500
  nsExec::Exec 'netsh advfirewall firewall delete rule name="PocketFS"'

  Delete "$INSTDIR\pocketfs-gui.exe"
  Delete "$INSTDIR\pocketfs-host.exe"
  Delete "$INSTDIR\pocketfs-agent.apk"
  Delete "$INSTDIR\adb.exe"
  Delete "$INSTDIR\AdbWinApi.dll"
  Delete "$INSTDIR\AdbWinUsbApi.dll"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\PocketFS\PocketFS.lnk"
  Delete "$SMPROGRAMS\PocketFS\卸载 PocketFS.lnk"
  RMDir "$SMPROGRAMS\PocketFS"
  Delete "$DESKTOP\PocketFS.lnk"
  DeleteRegKey HKLM "${UNINST_KEY}"
  ; WinFsp is shared with other software and is not removed.
SectionEnd
