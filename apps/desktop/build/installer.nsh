; NSIS custom hook for the JAK Shield uninstaller (Stage 10: clean restore).
;
; The desktop's connect-Claude-Desktop flow (apps/api/src/lib/claude-desktop-config.ts)
; makes a stable .pre-jak-shield backup of the user's Claude Desktop config before
; injecting the jak-shield MCP server entry. This macro is the uninstall half of
; that flow: it restores the original config, fully reversing the connection so
; the machine is returned to its pre-JAK-Shield state (installation is reversible).
;
; It is node-free and runs only if the backup exists (no-op if the user never
; connected Claude Desktop). JAK Shield userData (approvals/audit/settings/secret)
; is intentionally NOT deleted here — it is preserved by default so the user's
; audit history survives an accidental uninstall; users can delete %APPDATA%\JAK Shield
; manually if they want a full wipe. (deleteAppDataOnUninstall is false in electron-builder.yml.)

!macro customUnInstall
  ; $0 = APPDATA, $1 = live config, $2 = .pre-jak-shield backup
  ReadEnvStr $0 "APPDATA"
  ${If} $0 != ""
    StrCpy $1 "$0\Claude\claude_desktop_config.json"
    StrCpy $2 "$0\Claude\claude_desktop_config.json.pre-jak-shield"
    ClearErrors
    IfFileExists "$2" 0 +5
    Delete "$1"
    CopyFiles /SILENT "$2" "$1"
    DetailPrint "JAK Shield: restored Claude Desktop config from .pre-jak-shield backup."
    Goto +2
    DetailPrint "JAK Shield: no .pre-jak-shield backup found — Claude Desktop config untouched."
  ${EndIf}
!macroend