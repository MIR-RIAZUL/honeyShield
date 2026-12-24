; HoneyShield VPN Personal-Use Windows Installer (NSIS 3, x64)
; Installs honeyshield-ui.exe, honeyshield-service.exe, and unmodified wireguard.dll,
; registers & starts HoneyShieldService (LocalSystem), creates Start Menu shortcuts,
; handles clean upgrades over running versions, and cleanly removes service/adapter/WFP on uninstall.

Unicode True

!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "1.0.2"
!endif
!ifndef BIN_DIR
  !define BIN_DIR "..\target\release"
!endif

!define PRODUCT_NAME "HoneyShield VPN"
!define PRODUCT_PUBLISHER "Mir Riazul (HoneyShield Contributors)"
!define SERVICE_NAME "HoneyShieldService"
!define UNINST_REG "Software\Microsoft\Windows\CurrentVersion\Uninstall\HoneyShieldVPN"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "..\target\installer\HoneyShieldVPN-${PRODUCT_VERSION}-x64-Setup.exe"
InstallDir "$PROGRAMFILES64\HoneyShield VPN"
InstallDirRegKey HKLM "${UNINST_REG}" "InstallLocation"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show

!define MUI_ABORTWARNING
!define MUI_ICON "..\src-tauri\icons\icon.ico"
!define MUI_UNICON "..\src-tauri\icons\icon.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES

!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Launch HoneyShield VPN"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchHoneyShieldAsDesktopUser
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function LaunchHoneyShieldAsDesktopUser
  ; Use Explorer shell launch so UI starts in the interactive desktop user context (medium IL)
  ; rather than inheriting elevated installer token when UAC was approved.
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\honeyshield-ui.exe"'
FunctionEnd

Function .onInit
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}
FunctionEnd

Function un.onInit
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}
FunctionEnd

Section "HoneyShield VPN (Core + Service)" SecMain
  SectionIn RO

  ; 1. Stop running UI & previous service cleanly before copying binaries (supports in-place upgrade)
  nsExec::ExecToLog 'taskkill /F /IM honeyshield-ui.exe /T'
  Pop $0

  ${If} ${FileExists} "$INSTDIR\honeyshield-service.exe"
    nsExec::ExecToLog '"$INSTDIR\honeyshield-service.exe" stop'
    Pop $0
  ${EndIf}
  nsExec::ExecToLog 'sc.exe stop ${SERVICE_NAME}'
  Pop $0
  Sleep 800

  SetOutPath "$INSTDIR"

  ; 2. Install release binaries + unmodified WireGuardNT DLL + license/privacy docs
  File "${BIN_DIR}\honeyshield-ui.exe"
  File "${BIN_DIR}\honeyshield-service.exe"
  File "..\third_party\wireguard-nt\bin\amd64\wireguard.dll"
  File "..\LICENSE"
  File "..\PRIVACY.md"
  File "..\THIRD_PARTY_NOTICES.md"
  File "..\README.md"

  ; 3. Install / update HoneyShieldService (LocalSystem, AUTO_START) and verify pipe readiness
  nsExec::ExecToLog '"$INSTDIR\honeyshield-service.exe" ensure-running'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "HoneyShield VPN could not start HoneyShieldService (exit code $0). Ensure Administrator rights and BFE/NSI services are enabled."
    Abort
  ${EndIf}

  ; 4. Write uninstaller + 64-bit Add/Remove Programs metadata
  WriteUninstaller "$INSTDIR\uninstall.exe"
  SetRegView 64
  WriteRegStr HKLM "${UNINST_REG}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKLM "${UNINST_REG}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${UNINST_REG}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${UNINST_REG}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_REG}" "DisplayIcon" "$INSTDIR\honeyshield-ui.exe"
  WriteRegStr HKLM "${UNINST_REG}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_REG}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_REG}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_REG}" "NoRepair" 1
  WriteRegDWORD HKLM "${UNINST_REG}" "EstimatedSize" 16384

  ; 5. Create All-Users Start Menu shortcuts (main app + Emergency Restore failsafe + Uninstaller)
  SetShellVarContext all
  CreateDirectory "$SMPROGRAMS\HoneyShield VPN"
  CreateShortcut "$SMPROGRAMS\HoneyShield VPN\HoneyShield VPN.lnk" "$INSTDIR\honeyshield-ui.exe" "" "$INSTDIR\honeyshield-ui.exe" 0
  CreateShortcut "$SMPROGRAMS\HoneyShield VPN\Emergency Restore Internet.lnk" "$INSTDIR\honeyshield-service.exe" "emergency-restore" "$INSTDIR\honeyshield-ui.exe" 0
  CreateShortcut "$SMPROGRAMS\HoneyShield VPN\Uninstall HoneyShield VPN.lnk" "$INSTDIR\uninstall.exe" "" "$INSTDIR\uninstall.exe" 0
SectionEnd

Section "Uninstall"
  ; 1. Close UI gracefully / forcefully before tearing down service
  nsExec::ExecToLog 'taskkill /F /IM honeyshield-ui.exe /T'
  Pop $0

  ; 2. Run built-in service uninstaller FIRST:
  ;    stops HoneyShieldService, removes any active/orphan HoneyShield adapter,
  ;    deletes all HoneyShield WFP filters/sublayer/provider, flushes DNS, and deletes SCM entry.
  ${If} ${FileExists} "$INSTDIR\honeyshield-service.exe"
    nsExec::ExecToLog '"$INSTDIR\honeyshield-service.exe" uninstall'
    Pop $0
  ${Else}
    nsExec::ExecToLog 'sc.exe stop ${SERVICE_NAME}'
    Pop $0
    nsExec::ExecToLog 'sc.exe delete ${SERVICE_NAME}'
    Pop $0
  ${EndIf}
  Sleep 800

  ; 3. Remove per-user auto-start entry if previously enabled
  SetShellVarContext current
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "HoneyShieldVPN"

  ; 4. Remove Start Menu shortcuts and system-wide runtime policy / firewall state in ProgramData
  SetShellVarContext all
  RMDir /r "$SMPROGRAMS\HoneyShield VPN"
  RMDir /r "$APPDATA\HoneyShield"

  ; 6. Remove installed binaries and docs
  Delete "$INSTDIR\honeyshield-ui.exe"
  Delete "$INSTDIR\honeyshield-service.exe"
  Delete "$INSTDIR\wireguard.dll"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\PRIVACY.md"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; 7. Remove Add/Remove Programs registration
  SetRegView 64
  DeleteRegKey HKLM "${UNINST_REG}"
SectionEnd
