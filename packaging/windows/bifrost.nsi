; Bifrost setup: NSIS 3 Unicode, per-machine, x64. Build with
; packaging/windows/package.ps1, which stages the payload and generates the
; include files this script reads:
;
;   /DVERSION=1.2.3      product version shown to the user
;   /DVI_VERSION=1.2.3.0 numeric version for the file properties
;   /DSRC=<stage>        staged payload: SRC\core\* is always installed,
;                        SRC\gui\bifrost-quick.exe only with the desktop app.
;                        SRC\.. holds install-manifest.nsh, preflight-files.nsh,
;                        client-config.nsh, server-config.nsh and (unless
;                        /DNO_WEBVIEW2_BOOTSTRAPPER) MicrosoftEdgeWebview2Setup.exe
;   /DOUTFILE=<path>     setup to write
;
; Silent options (setup.exe /S ...):
;   /CLIENT /NOCLIENT       install (default) or leave out the client service
;   /SERVER /NOSERVER       install or leave out (default) the server service
;   /GUI /NOGUI             install (default) or leave out Bifrost Quick Access
;   /AUTOSTART /NOAUTOSTART start Bifrost Quick Access at sign-in (default on)
;   /UPSTREAM=host:port     Bifrost server for a newly created client config
; Upgrades keep the previous choices unless an option overrides them.
; Uninstall: uninstall.exe /S [/PURGE] (PURGE also deletes the configuration).

!macro REQUIRE name
  !ifndef ${name}
    !error "Pass /D${name}=..."
  !endif
!macroend
!insertmacro REQUIRE VERSION
!insertmacro REQUIRE VI_VERSION
!insertmacro REQUIRE SRC
!insertmacro REQUIRE OUTFILE

Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh
!include FileFunc.nsh
!include nsDialogs.nsh
!include TextFunc.nsh
!include WinMessages.nsh
!include WordFunc.nsh

!define PRODUCT "Bifrost"
!define PUBLISHER "rennerdo30"
!define PROJECT_URL "https://github.com/rennerdo30/bifrost-proxy"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Bifrost"
!define CLIENT_SVC "bifrost-client"
!define SERVER_SVC "bifrost-server"
!define CLIENT_EXE "bifrost-client.exe"
!define SERVER_EXE "bifrost-server.exe"
!define GUI_EXE "bifrost-quick.exe"
!define GUI_NAME "Bifrost Quick Access"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define RUN_VALUE "Bifrost Quick Access"
; Keep in sync with desktop/exit_windows.go.
!define EXIT_EVENT "Local\BifrostQuickAccess.Exit"
!define FW_RULE "Bifrost Server"
!define WEBVIEW2_CLIENT "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
; Well-known SIDs, so permissions do not depend on the Windows language.
!define SID_ADMINS "*S-1-5-32-544"

Name "${PRODUCT}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\Bifrost"
BrandingText "${PRODUCT} ${VERSION}"
VIProductVersion "${VI_VERSION}"
VIAddVersionKey /LANG=0 "ProductName" "${PRODUCT}"
VIAddVersionKey /LANG=0 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "FileDescription" "${PRODUCT} ${VERSION} setup"
VIAddVersionKey /LANG=0 "LegalCopyright" "${PUBLISHER}, MIT License"
VIAddVersionKey /LANG=0 "CompanyName" "${PUBLISHER}"

!define MUI_ICON "${SRC}\core\bifrost.ico"
!define MUI_UNICON "${SRC}\core\bifrost.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "$(WELCOME_TITLE)"
!define MUI_WELCOMEPAGE_TEXT "$(WELCOME_TEXT)"

!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION StartApp
!define MUI_FINISHPAGE_RUN_TEXT "$(FINISH_RUN)"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${SRC}\core\LICENSE.txt"
Page custom OptionsPage OptionsLeave
Page custom UpstreamPage UpstreamLeave
!insertmacro MUI_PAGE_INSTFILES
; A page's custom functions bind to the next page macro, so this must stay
; directly above MUI_PAGE_FINISH.
!define MUI_PAGE_CUSTOMFUNCTION_SHOW FinishShow
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
UninstPage custom un.DataPage
!insertmacro MUI_UNPAGE_INSTFILES

; The first language is the fallback; NSIS picks the user's UI language.
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "German"

; ---------------------------------------------------------------------------
; Text (English / German)
; ---------------------------------------------------------------------------
LangString WELCOME_TITLE ${LANG_ENGLISH} "Install Bifrost ${VERSION}"
LangString WELCOME_TITLE ${LANG_GERMAN} "Bifrost ${VERSION} installieren"
LangString WELCOME_TEXT ${LANG_ENGLISH} "Bifrost is a proxy client and server.$\r$\n$\r$\nSetup installs the bifrost-client and bifrost-server programs. On the next pages you choose which of them run as Windows services and whether to add the Bifrost Quick Access app.$\r$\n$\r$\nUpdating or uninstalling keeps your configuration."
LangString WELCOME_TEXT ${LANG_GERMAN} "Bifrost ist ein Proxy-Client und -Server.$\r$\n$\r$\nSetup installiert die Programme bifrost-client und bifrost-server. Auf den nächsten Seiten wählen Sie, welche davon als Windows-Dienst laufen und ob die App Bifrost Quick Access hinzugefügt wird.$\r$\n$\r$\nBeim Aktualisieren oder Deinstallieren bleibt Ihre Konfiguration erhalten."
LangString OPT_TITLE ${LANG_ENGLISH} "Components"
LangString OPT_TITLE ${LANG_GERMAN} "Komponenten"
LangString OPT_SUBTITLE ${LANG_ENGLISH} "Choose what Bifrost installs."
LangString OPT_SUBTITLE ${LANG_GERMAN} "Wählen Sie, was Bifrost installiert."
LangString OPT_CLIENT ${LANG_ENGLISH} "Bifrost client service (recommended)"
LangString OPT_CLIENT ${LANG_GERMAN} "Bifrost-Client-Dienst (empfohlen)"
LangString OPT_CLIENT_DESC ${LANG_ENGLISH} "Runs the local proxy (127.0.0.1:7380 HTTP, :7381 SOCKS5) as a Windows service that starts with Windows. Signed-in users may start and stop it from Bifrost Quick Access."
LangString OPT_CLIENT_DESC ${LANG_GERMAN} "Führt den lokalen Proxy (127.0.0.1:7380 HTTP, :7381 SOCKS5) als Windows-Dienst aus, der mit Windows startet. Angemeldete Benutzer können ihn in Bifrost Quick Access starten und stoppen."
LangString OPT_SERVER ${LANG_ENGLISH} "Bifrost server service"
LangString OPT_SERVER ${LANG_GERMAN} "Bifrost-Server-Dienst"
LangString OPT_SERVER_DESC ${LANG_ENGLISH} "Runs a Bifrost proxy server (port 7080 HTTP, 7180 SOCKS5) for other devices. It only accepts clients from private networks, and the firewall is opened for private and domain networks only."
LangString OPT_SERVER_DESC ${LANG_GERMAN} "Führt einen Bifrost-Proxyserver (Port 7080 HTTP, 7180 SOCKS5) für andere Geräte aus. Er nimmt nur Clients aus privaten Netzwerken an; die Firewall wird nur für private und Domänennetzwerke geöffnet."
LangString OPT_GUI ${LANG_ENGLISH} "Bifrost Quick Access app"
LangString OPT_GUI ${LANG_GERMAN} "App Bifrost Quick Access"
LangString OPT_GUI_DESC ${LANG_ENGLISH} "A small window and tray icon to connect, switch servers and see live traffic. With the client service installed it controls that service."
LangString OPT_GUI_DESC ${LANG_GERMAN} "Ein kleines Fenster mit Tray-Symbol zum Verbinden, Wechseln des Servers und Anzeigen des Datenverkehrs. Ist der Client-Dienst installiert, steuert es diesen Dienst."
LangString OPT_AUTOSTART ${LANG_ENGLISH} "Start Bifrost Quick Access in the tray when a user signs in"
LangString OPT_AUTOSTART ${LANG_GERMAN} "Bifrost Quick Access bei der Anmeldung im Tray starten"
LangString OPT_FOOTER ${LANG_ENGLISH} "Installs to $INSTDIR. The configuration is kept in $ConfigDir."
LangString OPT_FOOTER ${LANG_GERMAN} "Installiert nach $INSTDIR. Die Konfiguration liegt in $ConfigDir."
LangString UP_TITLE ${LANG_ENGLISH} "Bifrost server"
LangString UP_TITLE ${LANG_GERMAN} "Bifrost-Server"
LangString UP_SUBTITLE ${LANG_ENGLISH} "Where the client service sends traffic."
LangString UP_SUBTITLE ${LANG_GERMAN} "Wohin der Client-Dienst den Datenverkehr sendet."
LangString UP_LABEL ${LANG_ENGLISH} "Bifrost server address (host:port), for example proxy.example.com:7080:"
LangString UP_LABEL ${LANG_GERMAN} "Adresse des Bifrost-Servers (Host:Port), zum Beispiel proxy.example.com:7080:"
LangString UP_HINT ${LANG_ENGLISH} "You can leave this empty and add servers later in Bifrost Quick Access or the web dashboard."
LangString UP_HINT ${LANG_GERMAN} "Sie können das Feld leer lassen und Server später in Bifrost Quick Access oder im Web-Dashboard hinzufügen."
LangString UP_INVALID ${LANG_ENGLISH} "Enter the address as host:port, without spaces or quotes."
LangString UP_INVALID ${LANG_GERMAN} "Geben Sie die Adresse als Host:Port ohne Leerzeichen oder Anführungszeichen ein."
LangString FINISH_RUN ${LANG_ENGLISH} "Start Bifrost Quick Access"
LangString FINISH_RUN ${LANG_GERMAN} "Bifrost Quick Access starten"
LangString DATA_TITLE ${LANG_ENGLISH} "Configuration"
LangString DATA_TITLE ${LANG_GERMAN} "Konfiguration"
LangString DATA_SUBTITLE ${LANG_ENGLISH} "Your configuration is kept."
LangString DATA_SUBTITLE ${LANG_GERMAN} "Ihre Konfiguration bleibt erhalten."
LangString DATA_TEXT ${LANG_ENGLISH} "Bifrost keeps its configuration and logs, so a later install picks them up again:$\r$\n$\r$\n$ConfigDir$\r$\n$\r$\nDelete this folder yourself if you no longer need it."
LangString DATA_TEXT ${LANG_GERMAN} "Bifrost behält Konfiguration und Protokolle, damit eine spätere Installation sie wieder verwendet:$\r$\n$\r$\n$ConfigDir$\r$\n$\r$\nLöschen Sie diesen Ordner selbst, wenn Sie ihn nicht mehr benötigen."
LangString MSG_APP_OPEN ${LANG_ENGLISH} "Bifrost Quick Access is still open. Quit it from its tray icon, then choose Retry."
LangString MSG_APP_OPEN ${LANG_GERMAN} "Bifrost Quick Access ist noch geöffnet. Beenden Sie es über das Tray-Symbol und wählen Sie dann Wiederholen."
LangString MSG_LOCKED ${LANG_ENGLISH} "Bifrost files are in use (for example by a bifrost-client or bifrost-server started by hand). Close them, then choose Retry."
LangString MSG_LOCKED ${LANG_GERMAN} "Bifrost-Dateien werden verwendet (zum Beispiel von einem manuell gestarteten bifrost-client oder bifrost-server). Schließen Sie diese und wählen Sie dann Wiederholen."
LangString MSG_SEE_LOG ${LANG_ENGLISH} "See"
LangString MSG_SEE_LOG ${LANG_GERMAN} "Siehe"
LangString ERR_X64 ${LANG_ENGLISH} "Bifrost requires 64-bit Windows."
LangString ERR_X64 ${LANG_GERMAN} "Bifrost erfordert 64-Bit-Windows."
LangString ERR_SCM ${LANG_ENGLISH} "Cannot open the Windows Service Control Manager."
LangString ERR_SCM ${LANG_GERMAN} "Der Windows-Dienststeuerungs-Manager kann nicht geöffnet werden."
LangString ERR_QUERY ${LANG_ENGLISH} "Cannot query a Bifrost service."
LangString ERR_QUERY ${LANG_GERMAN} "Ein Bifrost-Dienst kann nicht abgefragt werden."
LangString ERR_STOP ${LANG_ENGLISH} "Could not stop a Bifrost service. Nothing was changed."
LangString ERR_STOP ${LANG_GERMAN} "Ein Bifrost-Dienst konnte nicht gestoppt werden. Es wurde nichts geändert."
LangString ERR_STOP_TIMEOUT ${LANG_ENGLISH} "A Bifrost service did not stop within 60 seconds. Nothing was changed."
LangString ERR_STOP_TIMEOUT ${LANG_GERMAN} "Ein Bifrost-Dienst wurde nicht innerhalb von 60 Sekunden gestoppt. Es wurde nichts geändert."
LangString ERR_DELETE ${LANG_ENGLISH} "Could not remove a Bifrost service registration."
LangString ERR_DELETE ${LANG_GERMAN} "Eine Bifrost-Dienstregistrierung konnte nicht entfernt werden."
LangString ERR_PENDING ${LANG_ENGLISH} "A Bifrost service is still being removed. Close the Services window and retry."
LangString ERR_PENDING ${LANG_GERMAN} "Ein Bifrost-Dienst wird noch entfernt. Schließen Sie das Fenster Dienste und versuchen Sie es erneut."
LangString ERR_APP_OPEN ${LANG_ENGLISH} "Bifrost Quick Access is still open. Nothing was changed."
LangString ERR_APP_OPEN ${LANG_GERMAN} "Bifrost Quick Access ist noch geöffnet. Es wurde nichts geändert."
LangString ERR_LOCKED ${LANG_ENGLISH} "Bifrost files are in use. Nothing was changed."
LangString ERR_LOCKED ${LANG_GERMAN} "Bifrost-Dateien werden verwendet. Es wurde nichts geändert."
LangString ERR_ENUM ${LANG_ENGLISH} "Cannot enumerate running applications."
LangString ERR_ENUM ${LANG_GERMAN} "Laufende Anwendungen können nicht aufgelistet werden."
LangString ERR_COPY ${LANG_ENGLISH} "Could not copy the Bifrost files."
LangString ERR_COPY ${LANG_GERMAN} "Die Bifrost-Dateien konnten nicht kopiert werden."
LangString ERR_UNINSTALLER ${LANG_ENGLISH} "Could not write the uninstaller."
LangString ERR_UNINSTALLER ${LANG_GERMAN} "Das Deinstallationsprogramm konnte nicht geschrieben werden."
LangString ERR_MANIFEST_WRITE ${LANG_ENGLISH} "Could not write the installed file list."
LangString ERR_MANIFEST_WRITE ${LANG_GERMAN} "Die Liste der installierten Dateien konnte nicht geschrieben werden."
LangString ERR_CONFIG ${LANG_ENGLISH} "Could not create the configuration in $ConfigDir."
LangString ERR_CONFIG ${LANG_GERMAN} "Die Konfiguration in $ConfigDir konnte nicht erstellt werden."
LangString ERR_CLIENT_SVC ${LANG_ENGLISH} "Could not install or start the Bifrost client service."
LangString ERR_CLIENT_SVC ${LANG_GERMAN} "Der Bifrost-Client-Dienst konnte nicht installiert oder gestartet werden."
LangString ERR_SERVER_SVC ${LANG_ENGLISH} "Could not install or start the Bifrost server service."
LangString ERR_SERVER_SVC ${LANG_GERMAN} "Der Bifrost-Server-Dienst konnte nicht installiert oder gestartet werden."
LangString ERR_SHORTCUT ${LANG_ENGLISH} "Could not create the Start menu entry."
LangString ERR_SHORTCUT ${LANG_GERMAN} "Der Startmenü-Eintrag konnte nicht erstellt werden."
LangString ERR_REGISTER ${LANG_ENGLISH} "Could not register Bifrost in Installed apps."
LangString ERR_REGISTER ${LANG_GERMAN} "Bifrost konnte nicht unter Installierte Apps registriert werden."
LangString ERR_MANIFEST_READ ${LANG_ENGLISH} "The installed file list is missing or damaged. Nothing was removed."
LangString ERR_MANIFEST_READ ${LANG_GERMAN} "Die Liste der installierten Dateien fehlt oder ist beschädigt. Es wurde nichts entfernt."
LangString ERR_REMOVE ${LANG_ENGLISH} "Could not remove a Bifrost file. Close Bifrost and retry."
LangString ERR_REMOVE ${LANG_GERMAN} "Eine Bifrost-Datei konnte nicht entfernt werden. Schließen Sie Bifrost und versuchen Sie es erneut."
LangString ERR_UNREGISTER ${LANG_ENGLISH} "Could not remove Bifrost from Installed apps."
LangString ERR_UNREGISTER ${LANG_GERMAN} "Bifrost konnte nicht aus Installierte Apps entfernt werden."
LangString WARN_WEBVIEW2 ${LANG_ENGLISH} "The Microsoft Edge WebView2 Runtime could not be installed. Bifrost Quick Access needs it; install it from microsoft.com and start the app again."
LangString WARN_WEBVIEW2 ${LANG_GERMAN} "Die Microsoft Edge WebView2 Runtime konnte nicht installiert werden. Bifrost Quick Access benötigt sie; installieren Sie sie von microsoft.com und starten Sie die App erneut."

; ---------------------------------------------------------------------------
; State
; ---------------------------------------------------------------------------
Var ClientBox
Var ServerBox
Var GuiBox
Var AutostartBox
Var UpstreamField
Var WantClient
Var WantServer
Var WantGui
Var WantAutostart
Var Upstream
Var Svc
Var ServiceState
Var ServicePid
Var SvcWasRunning
Var SvcExisted
Var ClientWasRunning
Var ServerWasRunning
Var ClientRemoved
Var ServerRemoved
Var ScCommand
Var ScResult
Var ProcessFound
Var Countdown
Var LogPath
Var IsUpgrade
Var SameUser
Var AppWasRunning
Var ManifestHandle
Var ManifestSize
Var ConfigDir
Var LogDir
Var Purge
Var ApiToken

!macro LOG text
  FileOpen $9 "$LogPath" a
  FileSeek $9 0 END
  FileWrite $9 "${text}$\r$\n"
  FileClose $9
!macroend

!macro FAIL text prefix
  ; Put removed services back before any dialog or the failure page.
  Call ${prefix}RestoreServices
  DetailPrint "ERROR: ${text}"
  !insertmacro LOG "ERROR: ${text}"
  MessageBox MB_OK|MB_ICONSTOP "${text}$\r$\n$(MSG_SEE_LOG) $LogPath." /SD IDOK
  SetErrorLevel 1
  Abort
!macroend

; ---------------------------------------------------------------------------
; Functions shared by setup and uninstaller
; ---------------------------------------------------------------------------
!macro COMMON_FUNCTIONS prefix

; Sets $ProcessFound to 1 when bifrost-quick.exe runs in any session.
; The stub is 32-bit: PROCESSENTRY32W is 556 bytes, szExeFile at offset 36.
Function ${prefix}FindApp
  StrCpy $ProcessFound 0
  System::Call 'kernel32::CreateToolhelp32Snapshot(i 2, i 0) p.r0'
  ${If} $0 == -1
    !insertmacro FAIL "$(ERR_ENUM)" "${prefix}"
  ${EndIf}
  System::Alloc 556
  Pop $1
  System::Call '*$1(i 556)'
  System::Call 'kernel32::Process32FirstW(p r0, p r1) i.r2'
  ${DoWhile} $2 != 0
    IntOp $3 $1 + 36
    System::Call '*$3(&w260 .r4)'
    ${If} $4 == "${GUI_EXE}"
      StrCpy $ProcessFound 1
      ${ExitDo}
    ${EndIf}
    System::Call 'kernel32::Process32NextW(p r0, p r1) i.r2'
  ${Loop}
  System::Free $1
  System::Call 'kernel32::CloseHandle(p r0)'
FunctionEnd

; Ask the app in this session to quit (it waits on a session-local event:
; closing its window only hides it to the tray), then wait for every copy to
; exit. Interactive runs ask the user to quit copies in other sessions; silent
; runs end them, since the app holds no unsaved state.
Function ${prefix}CloseApp
  System::Call 'kernel32::OpenEventW(i 2, i 0, w "${EXIT_EVENT}") p.r0'
  ${If} $0 != 0
    System::Call 'kernel32::SetEvent(p r0)'
    System::Call 'kernel32::CloseHandle(p r0)'
    !insertmacro LOG "Asked ${GUI_NAME} to quit."
  ${EndIf}
  retry_app:
  StrCpy $Countdown 30
  ${Do}
    Call ${prefix}FindApp
    ${If} $ProcessFound == 0
      Return
    ${EndIf}
    Sleep 500
    IntOp $Countdown $Countdown - 1
  ${LoopWhile} $Countdown > 0
  IfSilent 0 ask_user
    nsExec::ExecToLog /TIMEOUT=15000 '"$SYSDIR\taskkill.exe" /F /IM ${GUI_EXE}'
    Pop $0
    !insertmacro LOG "taskkill ${GUI_EXE} => $0"
    Sleep 1000
    Call ${prefix}FindApp
    ${If} $ProcessFound == 0
      Return
    ${EndIf}
    !insertmacro FAIL "$(ERR_APP_OPEN)" "${prefix}"
  ask_user:
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(MSG_APP_OPEN)" /SD IDCANCEL IDRETRY retry_app
  !insertmacro FAIL "$(ERR_APP_OPEN)" "${prefix}"
FunctionEnd

; SCM state of service $Svc by number (independent of the display language):
; 0 = absent, 1 = stopped, 2 = start pending, 3 = stop pending, 4 = running,
; -1 = marked for deletion.
Function ${prefix}QueryService
  StrCpy $ServiceState 0
  StrCpy $ServicePid 0
  System::Call 'advapi32::OpenSCManagerW(p 0, p 0, i 1) p.r0'
  ${If} $0 == 0
    !insertmacro FAIL "$(ERR_SCM)" "${prefix}"
  ${EndIf}
  System::Call 'advapi32::OpenServiceW(p r0, w "$Svc", i 4) p.r1 ?e'
  Pop $2
  ${If} $1 == 0
    System::Call 'advapi32::CloseServiceHandle(p r0)'
    ${If} $2 == 1072
      StrCpy $ServiceState -1
      Return
    ${EndIf}
    ${If} $2 != 1060
      !insertmacro FAIL "$(ERR_QUERY) ($Svc, Windows error $2)" "${prefix}"
    ${EndIf}
    Return
  ${EndIf}
  System::Alloc 36
  Pop $2
  System::Call 'advapi32::QueryServiceStatusEx(p r1, i 0, p r2, i 36, *i) i.r3'
  System::Call '*$2(i, i .r4, i, i, i, i, i, i .r5)'
  StrCpy $ServiceState $4
  StrCpy $ServicePid $5
  System::Free $2
  System::Call 'advapi32::CloseServiceHandle(p r1)'
  System::Call 'advapi32::CloseServiceHandle(p r0)'
  ${If} $3 == 0
    !insertmacro FAIL "$(ERR_QUERY) ($Svc)" "${prefix}"
  ${EndIf}
FunctionEnd

; Every sc.exe call is bounded and logged.
Function ${prefix}Sc
  DetailPrint "sc.exe $ScCommand"
  nsExec::ExecToLog /TIMEOUT=15000 '"$SYSDIR\sc.exe" $ScCommand'
  Pop $ScResult
  !insertmacro LOG "sc.exe $ScCommand => $ScResult"
FunctionEnd

; Stop service $Svc, wait, and delete its registration. Sets $SvcExisted and
; $SvcWasRunning.
; `service install` refuses an existing registration, so every install
; registers the current build from scratch.
Function ${prefix}RemoveService
  StrCpy $SvcWasRunning 0
  StrCpy $SvcExisted 0
  Call ${prefix}QueryService
  ${If} $ServiceState == 0
    Return
  ${EndIf}
  StrCpy $SvcExisted 1
  ${If} $ServiceState == 4
  ${OrIf} $ServiceState == 2
    StrCpy $SvcWasRunning 1
  ${EndIf}
  ${If} $ServiceState != 1
  ${AndIf} $ServiceState != 3
  ${AndIf} $ServiceState != -1
    StrCpy $ScCommand 'stop $Svc'
    Call ${prefix}Sc
    ${If} $ScResult != 0
    ${AndIf} $ScResult != 1062
      !insertmacro FAIL "$(ERR_STOP) ($Svc, sc.exe $ScResult)" "${prefix}"
    ${EndIf}
  ${EndIf}
  ; 60 s: the server drains connections for up to its 30 s graceful period
  ; before it tears down.
  StrCpy $Countdown 120
  ${Do}
    Call ${prefix}QueryService
    ${If} $ServiceState == 1
    ${OrIf} $ServiceState == 0
    ${OrIf} $ServiceState == -1
      ${ExitDo}
    ${EndIf}
    Sleep 500
    IntOp $Countdown $Countdown - 1
  ${LoopWhile} $Countdown > 0
  ${If} $Countdown == 0
    !insertmacro FAIL "$(ERR_STOP_TIMEOUT) ($Svc)" "${prefix}"
  ${EndIf}
  ${If} $ServiceState == 1
    StrCpy $ScCommand 'delete $Svc'
    Call ${prefix}Sc
    ${If} $ScResult != 0
    ${AndIf} $ScResult != 1060
    ${AndIf} $ScResult != 1072
      !insertmacro FAIL "$(ERR_DELETE) ($Svc, sc.exe $ScResult)" "${prefix}"
    ${EndIf}
  ${EndIf}
  StrCpy $Countdown 60
  ${Do}
    Call ${prefix}QueryService
    ${If} $ServiceState == 0
      Return
    ${EndIf}
    Sleep 500
    IntOp $Countdown $Countdown - 1
  ${LoopWhile} $Countdown > 0
  !insertmacro FAIL "$(ERR_PENDING) ($Svc)" "${prefix}"
FunctionEnd

; After a failure: register services this run removed again, so the PC is not
; left without them. Never recurses into FAIL.
Function ${prefix}RestoreServices
  Push $0
  Push $1
  ${If} $ClientRemoved == 1
  ${AndIf} ${FileExists} "$INSTDIR\${CLIENT_EXE}"
    StrCpy $ClientRemoved 0
    ; A failed install may have registered the new build already.
    nsExec::ExecToLog /TIMEOUT=90000 '"$INSTDIR\${CLIENT_EXE}" service uninstall'
    Pop $0
    nsExec::ExecToLog /TIMEOUT=60000 '"$INSTDIR\${CLIENT_EXE}" service install -c "$ConfigDir\client.yaml" --allow-user-control'
    Pop $0
    ${If} $0 == 0
    ${AndIf} $ClientWasRunning == 1
      nsExec::ExecToLog /TIMEOUT=15000 '"$SYSDIR\sc.exe" start ${CLIENT_SVC}'
      Pop $1
    ${EndIf}
    !insertmacro LOG "Client service restore after failure => $0"
  ${EndIf}
  ${If} $ServerRemoved == 1
  ${AndIf} ${FileExists} "$INSTDIR\${SERVER_EXE}"
    StrCpy $ServerRemoved 0
    nsExec::ExecToLog /TIMEOUT=90000 '"$INSTDIR\${SERVER_EXE}" service uninstall'
    Pop $0
    nsExec::ExecToLog /TIMEOUT=60000 '"$INSTDIR\${SERVER_EXE}" service install -c "$ConfigDir\server.yaml"'
    Pop $0
    ${If} $0 == 0
    ${AndIf} $ServerWasRunning == 1
      nsExec::ExecToLog /TIMEOUT=15000 '"$SYSDIR\sc.exe" start ${SERVER_SVC}'
      Pop $1
    ${EndIf}
    !insertmacro LOG "Server service restore after failure => $0"
  ${EndIf}
  Pop $1
  Pop $0
FunctionEnd

; Remove both services, remembering which existed and ran so a failure can
; restore exactly those.
Function ${prefix}RemoveServices
  StrCpy $Svc "${CLIENT_SVC}"
  Call ${prefix}RemoveService
  StrCpy $ClientWasRunning $SvcWasRunning
  StrCpy $ClientRemoved $SvcExisted
  StrCpy $Svc "${SERVER_SVC}"
  Call ${prefix}RemoveService
  StrCpy $ServerWasRunning $SvcWasRunning
  StrCpy $ServerRemoved $SvcExisted
FunctionEnd

; Close the app and stop and remove the services (their processes hold the
; program files open), then make sure no payload file is still in use. A
; failure after this point puts the removed services back.
Function ${prefix}PrepareFiles
  Call ${prefix}CloseApp
  Call ${prefix}RemoveServices
  retry_locks:
  !include "${SRC}\..\preflight-files.nsh"
  Return
  locked:
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(MSG_LOCKED)" /SD IDCANCEL IDRETRY retry_locks
  !insertmacro FAIL "$(ERR_LOCKED)" "${prefix}"
FunctionEnd

Function ${prefix}RemoveFirewallRule
  nsExec::ExecToLog /TIMEOUT=15000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="${FW_RULE}"'
  Pop $0
  !insertmacro LOG "firewall delete rule => $0"
FunctionEnd
!macroend
!insertmacro COMMON_FUNCTIONS ""
!insertmacro COMMON_FUNCTIONS "un."

!macro INIT
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "$(ERR_X64)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  StrCpy $ConfigDir "$APPDATA\Bifrost"
  StrCpy $LogDir "$ConfigDir\logs"
  ; Fixed location: services point at it, so no /D and no other folder.
  StrCpy $INSTDIR "$PROGRAMFILES64\Bifrost"
  StrCpy $LogPath "$TEMP\Bifrost-installer-${VERSION}.log"
  StrCpy $ClientRemoved 0
  StrCpy $ServerRemoved 0
  StrCpy $ClientWasRunning 0
  StrCpy $ServerWasRunning 0
  ; Starting the app is a per-user step: only when the elevated account is
  ; the signed-in user (a different administrator may have approved UAC).
  StrCpy $SameUser 0
  System::Call 'wtsapi32::WTSQuerySessionInformationW(p 0, i -1, i 5, *p .r0, *i .r1) i.r2'
  ${If} $2 != 0
    System::Call '*$0(&w256 .r3)'
    System::Call 'wtsapi32::WTSFreeMemory(p r0)'
    System::Call 'advapi32::GetUserNameW(w .r4, *i 257) i.r5'
    ${If} $5 != 0
    ${AndIf} $3 != ""
    ${AndIf} $3 == $4
      StrCpy $SameUser 1
    ${EndIf}
  ${EndIf}
!macroend

; Reads a /FLAG and /NOFLAG pair from the command line into a checkbox state.
!macro FLAG_PAIR var on off
  ClearErrors
  ${GetOptions} $R0 "${off}" $R1
  ${IfNot} ${Errors}
    StrCpy ${var} ${BST_UNCHECKED}
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "${on}" $R1
  ${IfNot} ${Errors}
    StrCpy ${var} ${BST_CHECKED}
  ${EndIf}
  ClearErrors
!macroend

Function .onInit
  !insertmacro INIT
  StrCpy $IsUpgrade 0
  ClearErrors
  ReadRegStr $0 HKLM "${UNINSTALL_KEY}" "InstallLocation"
  ${IfNot} ${Errors}
    StrCpy $IsUpgrade 1
  ${EndIf}
  ClearErrors

  ; Fresh installs: client service and app (with autostart), no server.
  ; Upgrades keep what is installed.
  StrCpy $WantClient ${BST_CHECKED}
  StrCpy $WantServer ${BST_UNCHECKED}
  StrCpy $WantGui ${BST_CHECKED}
  StrCpy $WantAutostart ${BST_CHECKED}
  ${If} $IsUpgrade == 1
    StrCpy $Svc "${CLIENT_SVC}"
    Call QueryService
    ${If} $ServiceState == 0
      StrCpy $WantClient ${BST_UNCHECKED}
    ${EndIf}
    StrCpy $Svc "${SERVER_SVC}"
    Call QueryService
    ${If} $ServiceState != 0
      StrCpy $WantServer ${BST_CHECKED}
    ${EndIf}
    ${IfNot} ${FileExists} "$INSTDIR\${GUI_EXE}"
      StrCpy $WantGui ${BST_UNCHECKED}
    ${EndIf}
    ClearErrors
    ReadRegStr $0 HKLM "${RUN_KEY}" "${RUN_VALUE}"
    ${If} ${Errors}
      StrCpy $WantAutostart ${BST_UNCHECKED}
    ${EndIf}
    ClearErrors
  ${EndIf}

  ${GetParameters} $R0
  !insertmacro FLAG_PAIR $WantClient "/CLIENT" "/NOCLIENT"
  !insertmacro FLAG_PAIR $WantServer "/SERVER" "/NOSERVER"
  !insertmacro FLAG_PAIR $WantGui "/GUI" "/NOGUI"
  !insertmacro FLAG_PAIR $WantAutostart "/AUTOSTART" "/NOAUTOSTART"
  StrCpy $Upstream ""
  ${GetOptions} $R0 "/UPSTREAM=" $Upstream
  ClearErrors
  Push $Upstream
  Call IsValidUpstream
  Pop $0
  ${If} $0 != 1
    !insertmacro LOG "Ignoring invalid /UPSTREAM value."
    StrCpy $Upstream ""
  ${EndIf}

  ; Was the app open? Then reopen it after an interactive upgrade.
  Call FindApp
  StrCpy $AppWasRunning $ProcessFound
FunctionEnd

Function .onInstSuccess
  IfSilent done
  ${If} $IsUpgrade == 1
  ${AndIf} $AppWasRunning == 1
  ${AndIf} $WantGui == ${BST_CHECKED}
    Call StartApp
  ${EndIf}
  done:
FunctionEnd

Function .onInstFailed
  Call RestoreServices
FunctionEnd

Function un.onInit
  !insertmacro INIT
  StrCpy $Purge 0
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/PURGE" $R1
  ${IfNot} ${Errors}
    StrCpy $Purge 1
  ${EndIf}
  ClearErrors
FunctionEnd

Function un.onUninstFailed
  Call un.RestoreServices
FunctionEnd

; Pushes 1 when the value on the stack is empty or host:port: a non-empty host
; without spaces, quotes, slashes, backslashes or @, and a port from 1 to
; 65535 after the last colon (so [::1]:7080 works). The value is written into
; a single-quoted YAML string and must pass the client's host:port check, or
; the service would refuse to start.
Function IsValidUpstream
  Exch $0
  Push $1
  Push $2
  Push $3
  Push $4
  ${If} $0 == ""
    StrCpy $0 1
    Goto done
  ${EndIf}
  StrCpy $3 -1 ; index of the last colon
  StrCpy $1 0
  ${Do}
    StrCpy $2 $0 1 $1
    ${If} $2 == ""
      ${ExitDo}
    ${EndIf}
    ${If} $2 == " "
    ${OrIf} $2 == "'"
    ${OrIf} $2 == '"'
    ${OrIf} $2 == "$\t"
    ${OrIf} $2 == "/"
    ${OrIf} $2 == "\"
    ${OrIf} $2 == "@"
      StrCpy $0 0
      Goto done
    ${EndIf}
    ${If} $2 == ":"
      StrCpy $3 $1
    ${EndIf}
    IntOp $1 $1 + 1
  ${Loop}
  ${If} $3 < 1 ; no colon, or no host before it
    StrCpy $0 0
    Goto done
  ${EndIf}
  IntOp $3 $3 + 1
  StrCpy $4 $0 "" $3 ; port text
  StrLen $1 $4
  StrCpy $2 $4 1
  ${If} $1 < 1
  ${OrIf} $1 > 5
  ${OrIf} $2 == "0" ; IntOp reads a leading 0 as octal
    StrCpy $0 0
    Goto done
  ${EndIf}
  StrCpy $1 0
  ${Do}
    StrCpy $2 $4 1 $1
    ${If} $2 == ""
      ${ExitDo}
    ${EndIf}
    ${If} $2 S< "0"
    ${OrIf} $2 S> "9"
      StrCpy $0 0
      Goto done
    ${EndIf}
    IntOp $1 $1 + 1
  ${Loop}
  IntOp $4 $4 + 0
  ${If} $4 < 1
  ${OrIf} $4 > 65535
    StrCpy $0 0
    Goto done
  ${EndIf}
  StrCpy $0 1
  done:
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; ---------------------------------------------------------------------------
; Pages
; ---------------------------------------------------------------------------
Function OptionsPage
  !insertmacro MUI_HEADER_TEXT "$(OPT_TITLE)" "$(OPT_SUBTITLE)"
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateCheckbox} 0 0 100% 12u "$(OPT_CLIENT)"
  Pop $ClientBox
  ${NSD_SetState} $ClientBox $WantClient
  ${NSD_CreateLabel} 12u 13u -12u 26u "$(OPT_CLIENT_DESC)"
  Pop $0
  ${NSD_CreateCheckbox} 0 42u 100% 12u "$(OPT_SERVER)"
  Pop $ServerBox
  ${NSD_SetState} $ServerBox $WantServer
  ${NSD_CreateLabel} 12u 55u -12u 26u "$(OPT_SERVER_DESC)"
  Pop $0
  ${NSD_CreateCheckbox} 0 84u 100% 12u "$(OPT_GUI)"
  Pop $GuiBox
  ${NSD_SetState} $GuiBox $WantGui
  ${NSD_OnClick} $GuiBox OptionsGuiClicked
  ${NSD_CreateLabel} 12u 97u -12u 18u "$(OPT_GUI_DESC)"
  Pop $0
  ${NSD_CreateCheckbox} 12u 116u -12u 12u "$(OPT_AUTOSTART)"
  Pop $AutostartBox
  ${NSD_SetState} $AutostartBox $WantAutostart
  ${NSD_CreateLabel} 0 132u 100% 10u "$(OPT_FOOTER)"
  Pop $0
  Call OptionsGuiClicked
  nsDialogs::Show
FunctionEnd

; Autostart only applies with the app.
Function OptionsGuiClicked
  ${NSD_GetState} $GuiBox $0
  ${If} $0 == ${BST_CHECKED}
    EnableWindow $AutostartBox 1
  ${Else}
    EnableWindow $AutostartBox 0
  ${EndIf}
FunctionEnd

Function OptionsLeave
  ${NSD_GetState} $ClientBox $WantClient
  ${NSD_GetState} $ServerBox $WantServer
  ${NSD_GetState} $GuiBox $WantGui
  ${NSD_GetState} $AutostartBox $WantAutostart
FunctionEnd

; Asked only when the client service is installed and has no config yet.
Function UpstreamPage
  ${If} $WantClient != ${BST_CHECKED}
  ${OrIf} ${FileExists} "$ConfigDir\client.yaml"
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "$(UP_TITLE)" "$(UP_SUBTITLE)"
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 20u "$(UP_LABEL)"
  Pop $0
  ${NSD_CreateText} 0 22u 100% 13u "$Upstream"
  Pop $UpstreamField
  ${NSD_CreateLabel} 0 42u 100% 30u "$(UP_HINT)"
  Pop $0
  nsDialogs::Show
FunctionEnd

Function UpstreamLeave
  ${NSD_GetText} $UpstreamField $Upstream
  Push $Upstream
  Call IsValidUpstream
  Pop $0
  ${If} $0 != 1
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(UP_INVALID)"
    Abort
  ${EndIf}
FunctionEnd

Function FinishShow
  ${If} $WantGui != ${BST_CHECKED}
  ${OrIf} $SameUser != 1
    SendMessage $mui.FinishPage.Run ${BM_SETCHECK} ${BST_UNCHECKED} 0
    ShowWindow $mui.FinishPage.Run ${SW_HIDE}
  ${EndIf}
FunctionEnd

Function un.DataPage
  !insertmacro MUI_HEADER_TEXT "$(DATA_TITLE)" "$(DATA_SUBTITLE)"
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 70u "$(DATA_TEXT)"
  Pop $0
  nsDialogs::Show
FunctionEnd

; Explorer hands the start to the running desktop shell, so the app gets the
; signed-in user's normal token, never this elevated one.
Function StartApp
  ${If} $SameUser != 1
  ${OrIf} $WantGui != ${BST_CHECKED}
    Return
  ${EndIf}
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\${GUI_EXE}"'
FunctionEnd

; ---------------------------------------------------------------------------
; Install steps
; ---------------------------------------------------------------------------

; Register service $Svc through the installed CLI (delayed automatic start,
; restart on failure; the client also lets signed-in users start and stop it),
; then start it and wait until it runs. Pushes 0 on success, else the step.
Function InstallService
  ${If} $Svc == "${CLIENT_SVC}"
    StrCpy $0 '"$INSTDIR\${CLIENT_EXE}" service install -c "$ConfigDir\client.yaml" --allow-user-control'
  ${Else}
    StrCpy $0 '"$INSTDIR\${SERVER_EXE}" service install -c "$ConfigDir\server.yaml"'
  ${EndIf}
  DetailPrint "$Svc service install"
  nsExec::ExecToLog /TIMEOUT=60000 '$0'
  Pop $1
  !insertmacro LOG "$Svc service install => $1"
  ${If} $1 != 0
    Push 1
    Return
  ${EndIf}
  StrCpy $ScCommand 'start $Svc'
  Call Sc
  ${If} $ScResult != 0
  ${AndIf} $ScResult != 1056
    Push 2
    Return
  ${EndIf}
  StrCpy $Countdown 60
  ${Do}
    Call QueryService
    ${If} $ServiceState == 4
      Push 0
      Return
    ${EndIf}
    ${If} $ServiceState == 1
      ; Stopped again right away: the service rejected its configuration.
      Push 3
      Return
    ${EndIf}
    Sleep 500
    IntOp $Countdown $Countdown - 1
  ${LoopWhile} $Countdown > 0
  Push 4
FunctionEnd


; Secures the configuration folder (secure-config.ps1: no reparse points,
; planted configs moved aside, Administrators owner, SYSTEM and
; Administrators only: the files hold upstream passwords and tokens) and
; writes the default configs that do not exist yet. Existing files are never
; touched. A new server config gets a random API token, so LAN clients cannot
; reach the server's management API through its own proxy.
Function WriteConfig
  InitPluginsDir
  File "/oname=$PLUGINSDIR\secure-config.ps1" "secure-config.ps1"
  ; Windows PowerShell 5.1 must not inherit a PowerShell 7 module path (setup
  ; started from a pwsh terminal), or its own modules fail to load. Unset it
  ; for this process; powershell.exe then uses its defaults.
  System::Call 'kernel32::SetEnvironmentVariableW(w "PSModulePath", p 0)'
  nsExec::ExecToStack /TIMEOUT=120000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\secure-config.ps1" -Dir "$ConfigDir"'
  Pop $0
  Pop $1
  DetailPrint "$1"
  !insertmacro LOG "secure-config $ConfigDir => $0$\r$\n$1"
  ${If} $0 != 0
    !insertmacro FAIL "$(ERR_CONFIG) (secure-config $0)" ""
  ${EndIf}
  ${IfNot} ${FileExists} "$ConfigDir\client.yaml"
    ClearErrors
    FileOpen $8 "$ConfigDir\client.yaml" w
    ${If} ${Errors}
      !insertmacro FAIL "$(ERR_CONFIG)" ""
    ${EndIf}
    !include "${SRC}\..\client-config.nsh"
    FileClose $8
    !insertmacro LOG "Wrote $ConfigDir\client.yaml."
  ${EndIf}
  ${IfNot} ${FileExists} "$ConfigDir\server.yaml"
    ; 256 random bits from two GUIDs, hex only.
    System::Call 'ole32::CoCreateGuid(g .r1)'
    System::Call 'ole32::CoCreateGuid(g .r2)'
    StrCpy $ApiToken "$1$2"
    ${WordReplace} $ApiToken "{" "" "+" $ApiToken
    ${WordReplace} $ApiToken "}" "" "+" $ApiToken
    ${WordReplace} $ApiToken "-" "" "+" $ApiToken
    ClearErrors
    FileOpen $8 "$ConfigDir\server.yaml" w
    ${If} ${Errors}
      !insertmacro FAIL "$(ERR_CONFIG)" ""
    ${EndIf}
    !include "${SRC}\..\server-config.nsh"
    FileClose $8
    !insertmacro LOG "Wrote $ConfigDir\server.yaml."
  ${EndIf}
  ; Files this run wrote are owned by the elevated account; make them
  ; Administrators-owned like the rest, so the next upgrade trusts them.
  nsExec::ExecToLog /TIMEOUT=60000 '"$SYSDIR\icacls.exe" "$ConfigDir" /setowner ${SID_ADMINS} /T /C /Q'
  Pop $0
  !insertmacro LOG "icacls /setowner $ConfigDir => $0"
  CreateDirectory "$LogDir"
FunctionEnd

; Installs the WebView2 Runtime the app needs when it is missing (Windows 11
; ships it; some Windows 10 PCs do not).
Function EnsureWebView2
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_CLIENT}" "pv"
  ${If} $0 != ""
  ${AndIf} $0 != "0.0.0.0"
    Return
  ${EndIf}
  ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_CLIENT}" "pv"
  ${If} $0 != ""
  ${AndIf} $0 != "0.0.0.0"
    Return
  ${EndIf}
!ifdef NO_WEBVIEW2_BOOTSTRAPPER
  !insertmacro LOG "WebView2 Runtime missing; this setup has no bootstrapper."
  MessageBox MB_OK|MB_ICONEXCLAMATION "$(WARN_WEBVIEW2)" /SD IDOK
!else
  InitPluginsDir
  File "/oname=$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" "${SRC}\..\MicrosoftEdgeWebview2Setup.exe"
  DetailPrint "Microsoft Edge WebView2 Runtime"
  nsExec::ExecToLog /TIMEOUT=600000 '"$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" /silent /install'
  Pop $0
  !insertmacro LOG "WebView2 bootstrapper => $0"
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(WARN_WEBVIEW2)" /SD IDOK
  ${EndIf}
!endif
FunctionEnd

Section "Bifrost"
  Call PrepareFiles
  SetOutPath "$INSTDIR"
  SetRebootFlag false

  ClearErrors
  File /r "${SRC}\core\*.*"
  ${If} ${Errors}
    !insertmacro FAIL "$(ERR_COPY)" ""
  ${EndIf}
  ${If} $WantGui == ${BST_CHECKED}
    ClearErrors
    File "${SRC}\gui\${GUI_EXE}"
    ${If} ${Errors}
      !insertmacro FAIL "$(ERR_COPY)" ""
    ${EndIf}
  ${Else}
    Delete "$INSTDIR\${GUI_EXE}"
  ${EndIf}

  ClearErrors
  WriteUninstaller "$INSTDIR\uninstall.exe"
  ${If} ${Errors}
    !insertmacro FAIL "$(ERR_UNINSTALLER)" ""
  ${EndIf}
  ; Each install appends its exact payload; keeping older entries means
  ; uninstall also removes files a later version no longer ships.
  ClearErrors
  FileOpen $8 "$INSTDIR\install-manifest.txt" a
  ${If} ${Errors}
    !insertmacro FAIL "$(ERR_MANIFEST_WRITE)" ""
  ${EndIf}
  FileSeek $8 0 END
  !include "${SRC}\..\install-manifest.nsh"
  FileClose $8

  Call WriteConfig

  ${If} $WantClient == ${BST_CHECKED}
    StrCpy $Svc "${CLIENT_SVC}"
    Call InstallService
    Pop $0
    ${If} $0 != 0
      !insertmacro FAIL "$(ERR_CLIENT_SVC) (step $0)" ""
    ${EndIf}
  ${EndIf}
  ; Registered or deliberately left out: nothing to restore any more.
  StrCpy $ClientRemoved 0

  Call RemoveFirewallRule
  ${If} $WantServer == ${BST_CHECKED}
    StrCpy $Svc "${SERVER_SVC}"
    Call InstallService
    Pop $0
    ${If} $0 != 0
      !insertmacro FAIL "$(ERR_SERVER_SVC) (step $0)" ""
    ${EndIf}
    nsExec::ExecToLog /TIMEOUT=15000 '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="${FW_RULE}" dir=in action=allow program="$INSTDIR\${SERVER_EXE}" enable=yes profile=private,domain'
    Pop $0
    !insertmacro LOG "firewall add rule => $0"
  ${EndIf}
  StrCpy $ServerRemoved 0

  ClearErrors
  ${If} $WantGui == ${BST_CHECKED}
    Call EnsureWebView2
    CreateShortcut "$SMPROGRAMS\${GUI_NAME}.lnk" "$INSTDIR\${GUI_EXE}" "" "$INSTDIR\bifrost.ico"
    ${If} ${Errors}
      !insertmacro FAIL "$(ERR_SHORTCUT)" ""
    ${EndIf}
    ${If} $WantAutostart == ${BST_CHECKED}
      ; Machine-wide, so every user gets the tray; --hidden starts in the tray.
      WriteRegStr HKLM "${RUN_KEY}" "${RUN_VALUE}" '"$INSTDIR\${GUI_EXE}" --hidden'
    ${Else}
      DeleteRegValue HKLM "${RUN_KEY}" "${RUN_VALUE}"
    ${EndIf}
  ${Else}
    Delete "$SMPROGRAMS\${GUI_NAME}.lnk"
    DeleteRegValue HKLM "${RUN_KEY}" "${RUN_VALUE}"
  ${EndIf}
  ClearErrors

  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "${PRODUCT}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "URLInfoAbout" "${PROJECT_URL}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\bifrost.ico"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
  ${If} ${Errors}
    !insertmacro FAIL "$(ERR_REGISTER)" ""
  ${EndIf}
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "EstimatedSize" $0
  !insertmacro LOG "Installed Bifrost ${VERSION} (client=$WantClient server=$WantServer gui=$WantGui autostart=$WantAutostart)."
SectionEnd

; ---------------------------------------------------------------------------
; Uninstall
; ---------------------------------------------------------------------------

; Validates every manifest entry before anything is deleted.
Function un.ValidateManifest
  ClearErrors
  FileOpen $ManifestHandle "$INSTDIR\install-manifest.txt" r
  ${If} ${Errors}
    !insertmacro FAIL "$(ERR_MANIFEST_READ)" "un."
  ${EndIf}
  FileSeek $ManifestHandle 0 END $ManifestSize
  FileSeek $ManifestHandle 0 SET
  ${If} $ManifestSize == 0
    !insertmacro FAIL "$(ERR_MANIFEST_READ)" "un."
  ${EndIf}
  ${Do}
    ClearErrors
    FileRead $ManifestHandle $0
    ${If} ${Errors}
      FileSeek $ManifestHandle 0 CUR $1
      ${If} $1 != $ManifestSize
        !insertmacro FAIL "$(ERR_MANIFEST_READ)" "un."
      ${EndIf}
      ${ExitDo}
    ${EndIf}
    ${TrimNewLines} $0 $0
    StrCpy $4 $0 2
    StrCpy $0 $0 "" 2
    ${If} $4 != "F|"
    ${AndIf} $4 != "D|"
      !insertmacro FAIL "$(ERR_MANIFEST_READ)" "un."
    ${EndIf}
    ; Entries for files that are not there (the app was never installed, or
    ; an earlier uninstall stopped halfway) have nothing to remove;
    ; GetFullPathName would return "" for them.
    ${IfNot} ${FileExists} "$INSTDIR\$0"
      ${Continue}
    ${EndIf}
    System::Call 'shlwapi::PathIsRelativeW(w r0) i.r2'
    ${If} $2 == 0
      !insertmacro FAIL "$(ERR_MANIFEST_READ)" "un."
    ${EndIf}
    System::Call 'shlwapi::StrPBrkW(w r0, w "*?:<>|") p.r2'
    ${If} $2 != 0
      !insertmacro FAIL "$(ERR_MANIFEST_READ)" "un."
    ${EndIf}
    GetFullPathName $1 "$INSTDIR\$0"
    StrCpy $2 "$INSTDIR\"
    StrLen $3 $2
    StrCpy $3 $1 $3
    ${If} $3 != $2
      !insertmacro FAIL "$(ERR_MANIFEST_READ)" "un."
    ${EndIf}
  ${Loop}
  FileSeek $ManifestHandle 0 SET
  ClearErrors
FunctionEnd

Function un.RemovePayload
  ${Do}
    ClearErrors
    FileRead $ManifestHandle $0
    ${If} ${Errors}
      ${ExitDo}
    ${EndIf}
    ${TrimNewLines} $0 $0
    StrCpy $4 $0 2
    StrCpy $0 $0 "" 2
    GetFullPathName $1 "$INSTDIR\$0"
    ${If} $4 == "F|"
      ${IfNot} ${FileExists} "$1"
        ${Continue}
      ${EndIf}
      ClearErrors
      Delete "$1"
      ${If} ${Errors}
        !insertmacro FAIL "$(ERR_REMOVE) ($1)" "un."
      ${EndIf}
    ${ElseIf} $4 == "D|"
      RMDir "$1" ; folders with unknown files stay
    ${EndIf}
  ${Loop}
  FileClose $ManifestHandle
  ClearErrors
  Delete "$INSTDIR\install-manifest.txt"
  ${If} ${Errors}
    !insertmacro FAIL "$(ERR_REMOVE) (install-manifest.txt)" "un."
  ${EndIf}
FunctionEnd

Section "Uninstall"
  Call un.ValidateManifest
  Call un.PrepareFiles
  ; Uninstalling: never put the services back.
  StrCpy $ClientRemoved 0
  StrCpy $ServerRemoved 0
  Call un.RemoveFirewallRule
  Call un.RemovePayload
  ClearErrors
  ${If} ${FileExists} "$INSTDIR\uninstall.exe"
    Delete "$INSTDIR\uninstall.exe"
    ${If} ${Errors}
      !insertmacro FAIL "$(ERR_REMOVE) (uninstall.exe)" "un."
    ${EndIf}
  ${EndIf}
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\${GUI_NAME}.lnk"
  DeleteRegValue HKLM "${RUN_KEY}" "${RUN_VALUE}"
  System::Call 'advapi32::RegDeleteKeyExW(p 0x80000002, w "${UNINSTALL_KEY}", i 0x100, i 0) i.r0'
  ${If} $0 != 0
  ${AndIf} $0 != 2
    !insertmacro FAIL "$(ERR_UNREGISTER) (Windows error $0)" "un."
  ${EndIf}
  ${If} $Purge == 1
    RMDir /r "$ConfigDir"
    !insertmacro LOG "Purged $ConfigDir."
  ${EndIf}
  ClearErrors
  SetErrorLevel 0
SectionEnd
