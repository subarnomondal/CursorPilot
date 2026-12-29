!define MUI_LICENSEPAGE_CHECKBOX
!define MUI_FINISHPAGE_TEXT "Thank you for installing CursorPilot!$\r$\n$\r$\nDeveloped by Subarno Mondal (RIVU). Your saved settings and API keys stay local on your device."
!define MUI_FINISHPAGE_LINK "Support Subarno Mondal (RIVU) on GitHub (github.com/subarnomondal)"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/subarnomondal"
!define MUI_UNFINISHPAGE_TEXT "Thank you for trying CursorPilot!$\r$\n$\r$\nDeveloped by Subarno Mondal (RIVU) (https://github.com/subarnomondal). Feedback & updates are always welcome!"

!include "nsDialogs.nsh"

!ifndef BUILD_UNINSTALLER
  Var RoleDialog
  Var RadioRegular
  Var RadioDeveloper
  Var ChkAge18
  Var IsDeveloperMode

  !macro customPageAfterChangeDir
    Page custom rolePageCreate rolePageLeave
    Function rolePageCreate
      !insertmacro MUI_HEADER_TEXT "Setup Preferences & Age Confirmation" "Choose your role and confirm eligibility before installing."
      nsDialogs::Create 1018
      Pop $RoleDialog
      ${If} $RoleDialog == error
        Abort
      ${EndIf}

      ${NSD_CreateLabel} 0 0 100% 14u "Are you a developer or tester? Select your role:"
      Pop $0

      ${NSD_CreateRadioButton} 0 16u 100% 14u "Regular User (hide security & bug bounty tools)"
      Pop $RadioRegular

      ${NSD_CreateRadioButton} 0 32u 100% 14u "Developer / Tester (show Security Audit & bug bounty tools)"
      Pop $RadioDeveloper

      ${NSD_CreateLabel} 0 50u 100% 30u "Security tools check headers, cookies, CORS, and exposed paths on sites you own or have permission to test. You can change this later in Settings."
      Pop $0

      ${NSD_CreateCheckbox} 0 86u 100% 24u "I confirm that I am 18 years or older (or age of majority) and agree to use CursorPilot responsibly and lawfully."
      Pop $ChkAge18

      ${If} ${FileExists} "$APPDATA\CursorPilot\developer-mode.flag"
        ${NSD_Check} $RadioDeveloper
      ${Else}
        ${NSD_Check} $RadioRegular
      ${EndIf}

      nsDialogs::Show
    FunctionEnd

    Function rolePageLeave
      ${NSD_GetState} $ChkAge18 $0
      ${If} $0 != ${BST_CHECKED}
        MessageBox MB_ICONEXCLAMATION|MB_OK "Please confirm that you are 18 years or older to install CursorPilot."
        Abort
      ${EndIf}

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
