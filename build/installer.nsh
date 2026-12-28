!define MUI_LICENSEPAGE_CHECKBOX
!define MUI_FINISHPAGE_TEXT "Thank you for installing CursorPilot!$\r$\n$\r$\nDeveloped by RIVU. Your saved settings and API keys stay local on your device."
!define MUI_FINISHPAGE_LINK "Support RIVU on GitHub (github.com/subarnomondal)"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/subarnomondal"
!define MUI_UNFINISHPAGE_TEXT "Thank you for trying CursorPilot!$\r$\n$\r$\nDeveloped by RIVU (https://github.com/subarnomondal). Feedback & updates are always welcome!"

!include "nsDialogs.nsh"

!ifndef BUILD_UNINSTALLER
  Var RoleDialog
  Var RadioRegular
  Var RadioDeveloper
  Var IsDeveloperMode

  !macro customPageAfterChangeDir
    Page custom rolePageCreate rolePageLeave
    Function rolePageCreate
      !insertmacro MUI_HEADER_TEXT "Are you a developer or tester?" "Choose which tools CursorPilot should show."
      nsDialogs::Create 1018
      Pop $RoleDialog
      ${If} $RoleDialog == error
        Abort
      ${EndIf}

      ${NSD_CreateLabel} 0 0 100% 24u "Select your role before installing CursorPilot:"
      Pop $0

      ${NSD_CreateRadioButton} 0 28u 100% 14u "Regular User (hide security & bug bounty tools)"
      Pop $RadioRegular

      ${NSD_CreateRadioButton} 0 48u 100% 14u "Developer / Tester (show Security Audit & bug bounty tools)"
      Pop $RadioDeveloper

      ${NSD_CreateLabel} 0 74u 100% 44u "Security tools check headers, cookies, CORS, and exposed paths on sites you own or have permission to test. Those warnings are technical audit items, not app errors. You can change this later in Settings."
      Pop $0

      ${If} ${FileExists} "$APPDATA\CursorPilot\developer-mode.flag"
        ${NSD_Check} $RadioDeveloper
      ${Else}
        ${NSD_Check} $RadioRegular
      ${EndIf}

      nsDialogs::Show
    FunctionEnd

    Function rolePageLeave
      ${NSD_GetState} $RadioDeveloper $0
      ${If} $0 == ${BST_CHECKED}
        StrCpy $IsDeveloperMode "1"
      ${Else}
        StrCpy $IsDeveloperMode "0"
      ${EndIf}
    FunctionEnd
  !macroend

  !macro customInstall
    CreateDirectory "$APPDATA\CursorPilot"
    ${If} $IsDeveloperMode == "1"
      FileOpen $0 "$APPDATA\CursorPilot\developer-mode.flag" w
      FileWrite $0 "1"
      FileClose $0
    ${Else}
      Delete "$APPDATA\CursorPilot\developer-mode.flag"
    ${EndIf}
  !macroend
!endif

!macro customHeader
  BrandingText " "
!macroend
