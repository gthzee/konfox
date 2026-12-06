; Könfox - uninstaller data-removal options.
;
; Upstream Firefox never offers to delete the profile on uninstall: it only
; offers a "profile refresh" (un.FindInstallSpecificProfile / ArgsProfileRefresh).
; This include adds an explicit, opt-in choice with a detailed breakdown plus a
; "remove everything" master option.
;
; DEFAULT IS KEEP. Every checkbox starts unchecked, and NSIS skips custom pages
; in silent mode, so nothing personal is removed unless the user ticks a box or
; passes /REMOVEPROFILE=1 or /PURGE=1.
;
; Staged to browser/installer/windows/nsis/konfox-uninstall-data.nsh and included
; by uninstaller.nsi. The page uses InstallOptions with the GROUP|NOTIFY master
; checkbox idiom copied from the installer's own extensions.ini page
; (preExtensions / leaveExtensions in installer.nsi), so ticking "remove
; everything" visibly ticks every item, and unticking one item clears the master.
; No new NSIS plugin dependency is introduced.
;
; ---------------------------------------------------------------------------
; SAFETY: step 36 renames AppName / AppRegName to "Konfox" and step 37 moves the
; registry vendor root to Software\Konfox, so Könfox shares neither ProgIDs nor
; any registry key with a real Mozilla Firefox install. This file still NEVER
; deletes Firefox's locations: the pre-rename / pre-root-move leftovers
; are handled separately and unconditionally by
; konfox-legacy-identity.nsh, which only touches names carrying this install's
; $AppUserModelID. This file only touches:
;   * Könfox's own data dirs. Step 28b sets MOZ_APP_PROFILE="Konfox" and
;     MOZ_APP_VENDOR="Konfox"; nsXREDirProvider::AppendProfilePath() on XP_WIN
;     appends a non-empty profile string as a single path component, so the real
;     locations are %APPDATA%\Konfox and %LOCALAPPDATA%\Konfox. Builds from
;     before step 28b used vendor+appname => %APPDATA%\Mozilla\konfox
;     (MOZ_APP_NAME is "konfox"), still distinct from Mozilla\Firefox.
;   * Könfox-branded registry keys, and install-specific VALUES under shared
;     keys, keyed by $INSTDIR / $AppUserModelID.
;   * Könfox-branded shortcuts. BrandShortName is @MOZ_APP_DISPLAYNAME@ =
;     "Könfox Nightly", so name matching cannot hit a Mozilla Firefox shortcut.
;   * $INSTDIR recursively, but only when $INSTDIR\uninstall\helper.exe existed
;     at un.onInit time, so a moved or hand-edited $INSTDIR can never cause a
;     recursive delete of an unrelated directory.
; ---------------------------------------------------------------------------
;
; Text is ASCII on purpose; product names come from the localizable
; $(KONFOX_*) strings, which use Fluent's { $BrandShortName } like every other
; installer string. That keeps this include free of source-charset ambiguity.

Var KonfoxRmProfile
Var KonfoxRmLocal
Var KonfoxRmReg
Var KonfoxRmShortcuts
Var KonfoxRmInstDir
Var KonfoxRmMaster
Var KonfoxInstDirSafe

; Field numbers in unremovedata.ini. Field 1 is the intro label, field 2 the
; master checkbox, fields 3..7 the items, field 8 the trailing warning label.
!define KONFOX_RM_FIRST_FIELD 3
!define KONFOX_RM_LAST_FIELD 7

; ---------------------------------------------------------------------------
; Machine-wide keys, inserted once per registry view so both the 64-bit and the
; 32-bit view are cleaned on x64 Windows.
; ---------------------------------------------------------------------------
!macro un.KonfoxDeleteHKLMKeys
  DeleteRegKey HKLM "Software\${BrandFullNameInternal}"
  DeleteRegKey HKLM "Software\Konfox\${BrandFullNameInternal}"
  DeleteRegKey HKLM "Software\Clients\StartMenuInternet\${AppRegName}-$AppUserModelID"
  DeleteRegValue HKLM "Software\RegisteredApplications" "${AppRegName}-$AppUserModelID"
  DeleteRegValue HKLM "Software\Konfox" "${BrandShortName}InstallerTest"
  DeleteRegValue HKLM "Software\Konfox\${AppName}\TaskBarIDs" "$INSTDIR"
!macroend

; ---------------------------------------------------------------------------
; Initialise option state. Called from un.onInit, before anything is deleted, so
; the $INSTDIR sanity check sees the still-present uninstaller helper.
; ---------------------------------------------------------------------------
Function un.KonfoxInitRemovalOptions
  StrCpy $KonfoxRmProfile "0"
  StrCpy $KonfoxRmLocal "0"
  StrCpy $KonfoxRmReg "0"
  StrCpy $KonfoxRmShortcuts "0"
  StrCpy $KonfoxRmInstDir "0"
  StrCpy $KonfoxRmMaster "0"
  StrCpy $KonfoxInstDirSafe "0"

  ${If} $INSTDIR != ""
  ${AndIf} ${FileExists} "$INSTDIR\uninstall\helper.exe"
    StrCpy $KonfoxInstDirSafe "1"
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------
; Silent / scripted uninstall support (the custom page is skipped when silent):
;   helper.exe /S /REMOVEPROFILE=1   -> profile + local data
;   helper.exe /S /PURGE=1           -> everything
; ---------------------------------------------------------------------------
Function un.KonfoxParseRemovalArgs
  ${GetParameters} $R0

  ClearErrors
  ${GetOptions} $R0 "/PURGE=" $R1
  ${IfNot} ${Errors}
  ${AndIf} $R1 == "1"
    StrCpy $KonfoxRmProfile "1"
    StrCpy $KonfoxRmLocal "1"
    StrCpy $KonfoxRmReg "1"
    StrCpy $KonfoxRmShortcuts "1"
    StrCpy $KonfoxRmInstDir "1"
  ${EndIf}

  ClearErrors
  ${GetOptions} $R0 "/REMOVEPROFILE=" $R1
  ${IfNot} ${Errors}
  ${AndIf} $R1 == "1"
    StrCpy $KonfoxRmProfile "1"
    StrCpy $KonfoxRmLocal "1"
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------
; The custom page. Header handling mirrors un.preConfirm; the control layout
; mirrors the installer's shortcuts.ini / extensions.ini pages. The trailing
; label is anchored to the bottom with negative coordinates, exactly like
; extensions.ini's OPTIONAL_EXTENSIONS_DESC, so it cannot overlap the items
; regardless of the page's dialog-unit height.
; ---------------------------------------------------------------------------
Function un.preRemoveData
  ; Same header fixups as un.preConfirm.
  GetDlgItem $0 $HWNDPARENT 1037
  SetCtlColors $0 SYSCLR:WINDOWTEXT SYSCLR:WINDOW
  GetDlgItem $0 $HWNDPARENT 1038
  ShowWindow $0 ${SW_HIDE}
  ${If} ${FileExists} "$INSTDIR\distribution\modern-header.bmp"
    Delete "$PLUGINSDIR\modern-header.bmp"
    CopyFiles /SILENT "$INSTDIR\distribution\modern-header.bmp" "$PLUGINSDIR\modern-header.bmp"
  ${EndIf}
  ${un.ChangeMUIHeaderImage} "$PLUGINSDIR\modern-header.bmp"

  !insertmacro MUI_HEADER_TEXT "$(KONFOX_REMOVE_DATA_TITLE)" ""

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Settings" NumFields "8"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 1" Type   "label"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 1" Text   "$(KONFOX_REMOVE_DATA_INTRO)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 1" Left   "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 1" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 1" Top    "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 1" Bottom "16"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" Type   "checkbox"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" Text   "$(KONFOX_REMOVE_EVERYTHING)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" State  "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" Left   "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" Top    "20"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" Bottom "30"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 2" Flags  "GROUP|NOTIFY"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" Type   "checkbox"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" Text   "$(KONFOX_REMOVE_PROFILE)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" State  "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" Left   "11"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" Top    "34"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" Bottom "44"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 3" Flags  "NOTIFY"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" Type   "checkbox"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" Text   "$(KONFOX_REMOVE_LOCAL)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" State  "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" Left   "11"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" Top    "48"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" Bottom "58"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 4" Flags  "NOTIFY"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" Type   "checkbox"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" Text   "$(KONFOX_REMOVE_REG)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" State  "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" Left   "11"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" Top    "62"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" Bottom "72"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 5" Flags  "NOTIFY"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" Type   "checkbox"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" Text   "$(KONFOX_REMOVE_SHORTCUTS)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" State  "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" Left   "11"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" Top    "76"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" Bottom "86"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 6" Flags  "NOTIFY"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" Type   "checkbox"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" Text   "$(KONFOX_REMOVE_INSTDIR)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" State  "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" Left   "11"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" Top    "90"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" Bottom "100"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 7" Flags  "NOTIFY"

  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 8" Type   "label"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 8" Text   "$(KONFOX_REMOVE_WARNING)"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 8" Left   "0"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 8" Right  "-1"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 8" Top    "-23"
  WriteINIStr "$PLUGINSDIR\unremovedata.ini" "Field 8" Bottom "-5"

  !insertmacro MUI_INSTALLOPTIONS_DISPLAY "unremovedata.ini"
FunctionEnd

; ---------------------------------------------------------------------------
; Page leave / notify handler. Structured exactly like leaveExtensions:
;   Settings.State == 0            -> Next was clicked, collect and confirm
;   Settings.State == 2            -> master toggled, sync every item
;   Settings.State in 3..7         -> item toggled, sync the master
; ---------------------------------------------------------------------------
Function un.leaveRemoveData
  ${MUI_INSTALLOPTIONS_READ} $0 "unremovedata.ini" "Settings" "NumFields"
  ${MUI_INSTALLOPTIONS_READ} $1 "unremovedata.ini" "Settings" "State"

  ; Last item field index (NumFields minus the trailing label).
  IntOp $0 $0 - 1

  ${If} $1 > $0
    ; Notification from a non-item field; nothing to do.
    Abort
  ${ElseIf} $1 == 0
    ${MUI_INSTALLOPTIONS_READ} $KonfoxRmMaster    "unremovedata.ini" "Field 2" "State"
    ${MUI_INSTALLOPTIONS_READ} $KonfoxRmProfile   "unremovedata.ini" "Field 3" "State"
    ${MUI_INSTALLOPTIONS_READ} $KonfoxRmLocal     "unremovedata.ini" "Field 4" "State"
    ${MUI_INSTALLOPTIONS_READ} $KonfoxRmReg       "unremovedata.ini" "Field 5" "State"
    ${MUI_INSTALLOPTIONS_READ} $KonfoxRmShortcuts "unremovedata.ini" "Field 6" "State"
    ${MUI_INSTALLOPTIONS_READ} $KonfoxRmInstDir   "unremovedata.ini" "Field 7" "State"

    ; The live sync above already keeps these consistent; expanding the master
    ; here as well means the outcome never depends on a missed notification.
    ${If} $KonfoxRmMaster == ${BST_CHECKED}
      StrCpy $KonfoxRmProfile "1"
      StrCpy $KonfoxRmLocal "1"
      StrCpy $KonfoxRmReg "1"
      StrCpy $KonfoxRmShortcuts "1"
      StrCpy $KonfoxRmInstDir "1"
    ${EndIf}

    ${If} $KonfoxRmProfile == "1"
    ${OrIf} $KonfoxRmLocal == "1"
    ${OrIf} $KonfoxRmReg == "1"
    ${OrIf} $KonfoxRmShortcuts == "1"
    ${OrIf} $KonfoxRmInstDir == "1"
      MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "$(KONFOX_REMOVE_CONFIRM)" \
        IDYES konfox_removal_confirmed
      ; Stay on the page so the user can untick and continue.
      Abort
      konfox_removal_confirmed:
    ${EndIf}
  ${ElseIf} $1 == 2
    ; Master toggled: check/uncheck every item to match.
    ${MUI_INSTALLOPTIONS_READ} $1 "unremovedata.ini" "Field 2" "State"
    StrCpy $2 ${KONFOX_RM_FIRST_FIELD}
    ${Do}
      ${MUI_INSTALLOPTIONS_READ} $3 "unremovedata.ini" "Field $2" "HWND"
      SendMessage $3 ${BM_SETCHECK} $1 0
      ${If} $2 == $0
        ${ExitDo}
      ${EndIf}
      IntOp $2 $2 + 1
    ${Loop}
    Abort
  ${Else}
    ; An item toggled: the master is checked only when every item is checked.
    StrCpy $1 ${BST_CHECKED}
    StrCpy $2 ${KONFOX_RM_FIRST_FIELD}
    ${Do}
      ${MUI_INSTALLOPTIONS_READ} $3 "unremovedata.ini" "Field $2" "State"
      ${If} $3 == ${BST_UNCHECKED}
        StrCpy $1 ${BST_UNCHECKED}
        ${ExitDo}
      ${EndIf}
      ${If} $2 == $0
        ${ExitDo}
      ${EndIf}
      IntOp $2 $2 + 1
    ${Loop}
    ${MUI_INSTALLOPTIONS_READ} $3 "unremovedata.ini" "Field 2" "HWND"
    SendMessage $3 ${BM_SETCHECK} $1 0
    Abort
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------
; Perform the removal. Called at the very end of the Uninstall section, after
; upstream has removed the app files, shortcuts and registration (including the
; maintenance-service block, which changes the registry view).
; ---------------------------------------------------------------------------
Function un.KonfoxRemoveSelectedData
  ; $APPDATA / $DESKTOP must resolve to the invoking user, not "all users".
  SetShellVarContext current

  ${If} $KonfoxRmProfile == "1"
    ; Bookmarks, passwords, history, extensions, cookies, prefs, crash reports.
    ; NOTE: Könfox keeps profiles.ini and every profile under one shared root,
    ; so this removes *all* of this Windows user's Könfox profiles, not just the
    ; default profile of this installation. The page's warning text says so.
    RMDir /r "$APPDATA\Konfox"
    ; Layout used before step 28b (vendor "Mozilla" + app name "konfox").
    RMDir /r "$APPDATA\Mozilla\konfox"
  ${EndIf}

  ${If} $KonfoxRmLocal == "1"
    ; Cache, thumbnails, safebrowsing, update staging.
    RMDir /r "$LOCALAPPDATA\Konfox"
    RMDir /r "$LOCALAPPDATA\Mozilla\konfox"
  ${EndIf}

  ${If} $KonfoxRmReg == "1"
    DeleteRegKey HKCU "Software\${BrandFullNameInternal}"
    DeleteRegKey HKCU "Software\Konfox\${BrandFullNameInternal}"
    DeleteRegKey HKCU "Software\Clients\StartMenuInternet\${AppRegName}-$AppUserModelID"
    DeleteRegValue HKCU "Software\RegisteredApplications" "${AppRegName}-$AppUserModelID"
    DeleteRegValue HKCU "Software\Konfox\${AppName}\TaskBarIDs" "$INSTDIR"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Konfox-${AppName}-$AppUserModelID"
!ifdef MOZ_LAUNCHER_PROCESS
    DeleteRegValue HKCU ${MOZ_LAUNCHER_SUBKEY} "$INSTDIR\${FileMainEXE}|Launcher"
    DeleteRegValue HKCU ${MOZ_LAUNCHER_SUBKEY} "$INSTDIR\${FileMainEXE}|Browser"
    DeleteRegValue HKCU ${MOZ_LAUNCHER_SUBKEY} "$INSTDIR\${FileMainEXE}|Image"
    DeleteRegValue HKCU ${MOZ_LAUNCHER_SUBKEY} "$INSTDIR\${FileMainEXE}|Telemetry"
!endif
    ; The "offer Reset on reinstall" marker this uninstaller writes itself,
    ; now under Software\Konfox\Konfox (step 37). ReinstallCheck.sys.mjs reads
    ; the same key, so writing one and clearing the other would leave residue.
    ; Leaving it behind is exactly the residue we want gone.
    DeleteRegValue HKCU "Software\Konfox\${AppName}" "Uninstalled-${UpdateChannel}"
    DeleteRegKey HKCU "Software\Konfox\${AppName}\Installer\$AppUserModelID"
    DeleteRegValue HKCU "Software\Konfox\${AppName}\32to64DidMigrate" "$INSTDIR"
    DeleteRegValue HKLM "Software\Konfox\${AppName}\32to64DidMigrate" "$INSTDIR"
    ; Now that ${AppName} is Konfox these keys are ours, but another Könfox
    ; installation may still share them. /ifempty drops them only when nothing
    ; is left, and RegDeleteKey refuses keys that still have subkeys anyway.
    DeleteRegKey /ifempty HKCU "Software\Konfox\${AppName}\TaskBarIDs"
    DeleteRegKey /ifempty HKLM "Software\Konfox\${AppName}\TaskBarIDs"
    DeleteRegKey /ifempty HKCU "Software\Konfox\${AppName}"
    DeleteRegKey /ifempty HKLM "Software\Konfox\${AppName}"
    DeleteRegKey /ifempty HKCU "Software\Konfox"
    DeleteRegKey /ifempty HKLM "Software\Konfox"

    ; Leftovers from builds before step 37, when the vendor root was still
    ; Mozilla. ${AppName} = "Konfox" and ${BrandFullNameInternal} =
    ; "Konfox Nightly" are names no Mozilla product uses, so these whole keys
    ; are attributable to Könfox. The shared vendor root itself is /ifempty.
    DeleteRegKey HKCU "Software\Mozilla\${AppName}"
    DeleteRegKey HKLM "Software\Mozilla\${AppName}"
    DeleteRegKey HKCU "Software\Mozilla\${BrandFullNameInternal}"
    DeleteRegKey HKLM "Software\Mozilla\${BrandFullNameInternal}"
    DeleteRegKey /ifempty HKCU "Software\Mozilla"
    DeleteRegKey /ifempty HKLM "Software\Mozilla"

    ${If} ${RunningX64}
    ${OrIf} ${IsNativeARM64}
      ; SetRegView lastused is a one-level undo: 64 -> 32 -> lastused would
      ; leave the caller in the 64-bit view. Nest instead.
      SetRegView 64
      !insertmacro un.KonfoxDeleteHKLMKeys
      SetRegView lastused
      !insertmacro un.KonfoxDeleteHKLMKeys
    ${Else}
      !insertmacro un.KonfoxDeleteHKLMKeys
    ${EndIf}
  ${EndIf}

  ${If} $KonfoxRmShortcuts == "1"
    ; Upstream's un.DeleteShortcuts only removes entries listed in the install
    ; log whose target still resolves to this $INSTDIR, so renamed or broken
    ; shortcuts survive. These names are Könfox-specific, so sweeping them is
    ; safe with respect to a real Mozilla Firefox install.
    SetShellVarContext current
    Delete "$DESKTOP\${BrandShortName}.lnk"
    Delete "$DESKTOP\${BrandFullName}.lnk"
    Delete "$DESKTOP\${BrandShortName}.exe"
    Delete "$QUICKLAUNCH\${BrandShortName}.lnk"
    Delete "$QUICKLAUNCH\${BrandFullName}.lnk"
    Delete "$SMPROGRAMS\${BrandShortName}.lnk"
    Delete "$SMPROGRAMS\${BrandFullName}.lnk"
    Delete "$SMPROGRAMS\$(PRIVATE_BROWSING_SHORTCUT_TITLE).lnk"
    Delete "$SENDTO\${BrandShortName}.lnk"
    SetShellVarContext all
    Delete "$DESKTOP\${BrandShortName}.lnk"
    Delete "$DESKTOP\${BrandFullName}.lnk"
    Delete "$DESKTOP\${BrandShortName}.exe"
    Delete "$SMPROGRAMS\${BrandShortName}.lnk"
    Delete "$SMPROGRAMS\${BrandFullName}.lnk"
    Delete "$SMPROGRAMS\$(PRIVATE_BROWSING_SHORTCUT_TITLE).lnk"
    SetShellVarContext current
  ${EndIf}

  ${If} $KonfoxRmInstDir == "1"
  ${AndIf} $KonfoxInstDirSafe == "1"
    ; Upstream only RmDir's $INSTDIR when empty; this removes leftovers such as
    ; logs, crash dumps and files dropped in by third parties. /REBOOTOK because
    ; the running helper.exe lives in $INSTDIR\uninstall and is locked until the
    ; process exits - the same reason upstream uses /REBOOTOK for that directory.
    RMDir /r /REBOOTOK "$INSTDIR"
  ${EndIf}
FunctionEnd
