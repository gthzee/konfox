; Könfox - removal of the Firefox-named / Mozilla-rooted identity left behind by
; older Könfox builds.
;
; Two generations of leftovers exist:
;
;   * pre-step-36 builds inherited upstream's identity: AppName/AppRegName were
;     "Firefox", so they registered ProgIDs "FirefoxHTML-<aumid>",
;     "FirefoxPDF-<aumid>", "FirefoxURL-<aumid>", a StartMenuInternet key
;     "Firefox-<aumid>", and stored state under Software\Mozilla\Firefox.
;   * pre-step-37 builds kept Mozilla as the registry *vendor root*, so they
;     wrote Software\Mozilla\Konfox\... and Software\Mozilla\Konfox Nightly\...
;
; Step 37 moved every Könfox registry location to Software\Konfox\Konfox (the
; vendor\app pair that MOZ_APP_VENDOR="Konfox" + MOZ_APP_NAME="konfox" already
; produce at runtime), so the current code no longer knows any of those old
; names. Without this cleanup an upgraded machine keeps stale duplicates forever.
;
; SAFETY - three categories, and nothing else:
;   1. AUMID/INSTDIR-scoped. $AppUserModelID is the CityHash of *this* install
;      directory, so a real Mozilla Firefox install cannot match it.
;   2. Könfox-exclusive names. ${AppName} expands to "Konfox" and
;      ${BrandFullNameInternal} to "Konfox Nightly". Real Firefox uses
;      "Mozilla Firefox", "Nightly" or "Firefox Developer Edition" - never these.
;      check_app_identity.py asserts AppName == "Konfox", which is what makes
;      this category safe.
;   3. /ifempty, for a key another product may legitimately still own.
;
; The macro is parameterised so the installer and the uninstaller share one
; definition, following Mozilla's own ${_MOZFUNC_UN} convention:
;   !insertmacro KonfoxCleanLegacyIdentity ""      ; installer
;   !insertmacro KonfoxCleanLegacyIdentity "un."   ; uninstaller
; RegCleanAppHandler is already inserted in both scripts, and it verifies that the
; handler's command points inside $INSTDIR before deleting anything.

!ifndef KONFOX_LEGACY_IDENTITY_NSH
!define KONFOX_LEGACY_IDENTITY_NSH

; Set to "1" when a real Mozilla Firefox install is registered on this machine.
; Named (rather than a scratch register) so the guard is self-documenting and so
; the static auditor can recognise it.
Var KonfoxForeignFirefox

; Probe one registry view for the install-registration keys a real Firefox
; writes. shared.nsh SetAppKeys stores "CurrentVersion" directly under
; Software\Mozilla\<BrandFullNameInternal>, which is exactly what we read here.
; Only $2 is used; the caller saves it.
!macro _KonfoxProbeFirefoxView HIVE VIEW
  SetRegView ${VIEW}
  ReadRegStr $2 ${HIVE} "Software\Mozilla\Mozilla Firefox" "CurrentVersion"
  ${If} $2 != ""
    StrCpy $KonfoxForeignFirefox "1"
  ${EndIf}
  ReadRegStr $2 ${HIVE} "Software\Mozilla\Nightly" "CurrentVersion"
  ${If} $2 != ""
    StrCpy $KonfoxForeignFirefox "1"
  ${EndIf}
  ReadRegStr $2 ${HIVE} "Software\Mozilla\Firefox Developer Edition" "CurrentVersion"
  ${If} $2 != ""
    StrCpy $KonfoxForeignFirefox "1"
  ${EndIf}
  ReadRegStr $2 ${HIVE} "Software\Mozilla\Aurora" "CurrentVersion"
  ${If} $2 != ""
    StrCpy $KonfoxForeignFirefox "1"
  ${EndIf}
  SetRegView lastused
!macroend

; The body runs once per registry view. NSIS installers are 32-bit processes, so
; without this a 64-bit Könfox install's HKLM keys (which live in the 64-bit view,
; not Wow6432Node) would never be cleaned.
!macro _KonfoxCleanLegacyIdentityBody UN
  ; Save every register this macro touches - it is inserted into the middle of
  ; RemoveDeprecatedKeys / Section Uninstall, whose own values must survive.
  Push $0
  Push $1
  Push $2
  Push $3

  ; --- ProgIDs (guarded by RegCleanAppHandler's $INSTDIR check) -------------
  ${${UN}RegCleanAppHandler} "FirefoxHTML-$AppUserModelID"
  ${${UN}RegCleanAppHandler} "FirefoxPDF-$AppUserModelID"
  ${${UN}RegCleanAppHandler} "FirefoxURL-$AppUserModelID"

  ; --- OpenWithProgids values for those ProgIDs ----------------------------
  ; Only our own AUMID-suffixed value name is removed; the extension key and
  ; every other application's value are left alone.
  DeleteRegValue HKCU "Software\Classes\.htm\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.htm\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.html\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.html\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.shtml\OpenWithProgids" "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.shtml\OpenWithProgids" "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.xht\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.xht\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.xhtml\OpenWithProgids" "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.xhtml\OpenWithProgids" "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.oga\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.oga\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.ogg\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.ogg\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.ogv\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.ogv\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.webm\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.webm\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.svg\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.svg\OpenWithProgids"   "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.webp\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.webp\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.avif\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.avif\OpenWithProgids"  "FirefoxHTML-$AppUserModelID"
  DeleteRegValue HKCU "Software\Classes\.pdf\OpenWithProgids"   "FirefoxPDF-$AppUserModelID"
  DeleteRegValue HKLM "Software\Classes\.pdf\OpenWithProgids"   "FirefoxPDF-$AppUserModelID"

  ; --- StartMenuInternet / RegisteredApplications --------------------------
  DeleteRegKey HKLM "Software\Clients\StartMenuInternet\Firefox-$AppUserModelID"
  DeleteRegKey HKCU "Software\Clients\StartMenuInternet\Firefox-$AppUserModelID"
  DeleteRegValue HKLM "Software\RegisteredApplications" "Firefox-$AppUserModelID"
  DeleteRegValue HKCU "Software\RegisteredApplications" "Firefox-$AppUserModelID"

  ; --- "Open with" explorer command verb ----------------------------------
  DeleteRegKey HKCU "Software\Classes\*\shell\Firefox-$AppUserModelID"
  DeleteRegKey HKLM "Software\Classes\*\shell\Firefox-$AppUserModelID"

  ; --- launch-on-login ----------------------------------------------------
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Mozilla-Firefox-$AppUserModelID"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Mozilla-${AppName}-$AppUserModelID"

  ; --- pre-step-36 state: Software\Mozilla\Firefox -------------------------
  ; Value keyed by this $INSTDIR only; a real Firefox install's values stay.
  DeleteRegValue HKLM "Software\Mozilla\Firefox\TaskBarIDs" "$INSTDIR"
  DeleteRegValue HKCU "Software\Mozilla\Firefox\TaskBarIDs" "$INSTDIR"
  DeleteRegKey HKLM "Software\Mozilla\Firefox\Installer\$AppUserModelID"
  DeleteRegKey HKCU "Software\Mozilla\Firefox\Installer\$AppUserModelID"
  DeleteRegValue HKLM "Software\Mozilla\Firefox\32to64DidMigrate" "$INSTDIR"
  DeleteRegValue HKCU "Software\Mozilla\Firefox\32to64DidMigrate" "$INSTDIR"

  ; --- pre-step-37 state: Software\Mozilla\Konfox --------------------------
  ; ${AppName} is "Konfox", a name no Mozilla product uses, so these whole keys
  ; are attributable to Könfox. The per-install values are still scoped first.
  DeleteRegValue HKLM "Software\Mozilla\${AppName}\TaskBarIDs" "$INSTDIR"
  DeleteRegValue HKCU "Software\Mozilla\${AppName}\TaskBarIDs" "$INSTDIR"
  DeleteRegKey HKLM "Software\Mozilla\${AppName}\Installer\$AppUserModelID"
  DeleteRegKey HKCU "Software\Mozilla\${AppName}\Installer\$AppUserModelID"
  DeleteRegValue HKLM "Software\Mozilla\${AppName}\32to64DidMigrate" "$INSTDIR"
  DeleteRegValue HKCU "Software\Mozilla\${AppName}\32to64DidMigrate" "$INSTDIR"
  DeleteRegKey HKCU "Software\Mozilla\${AppName}"
  DeleteRegKey HKLM "Software\Mozilla\${AppName}"

  ; --- pre-step-37 install registration -----------------------------------
  ; SetAppKeys used to write two shapes under the Mozilla vendor root:
  ;   Software\Mozilla\<product>\<version> (<arch> <lang>)\{Main,Uninstall}
  ;   Software\Mozilla\<product> <version>\{bin,extensions}
  ; <product> is ${BrandFullNameInternal} = "Konfox Nightly". The first shape is
  ; a single exclusive key. The second creates *siblings*, so enumerate the
  ; vendor root and remove only names that start with our own product name
  ; followed by a space. "Mozilla Firefox 145.0" can never match that prefix.
  DeleteRegKey HKCU "Software\Mozilla\${BrandFullNameInternal}"
  DeleteRegKey HKLM "Software\Mozilla\${BrandFullNameInternal}"
  StrLen $2 "${BrandFullNameInternal} "
  StrCpy $0 0
  ${Do}
    EnumRegKey $1 HKCU "Software\Mozilla" $0
    ${If} $1 == ""
      ${ExitDo}
    ${EndIf}
    StrCpy $3 "$1" $2
    ${If} $3 == "${BrandFullNameInternal} "
      DeleteRegKey HKCU "Software\Mozilla\$1"
    ${Else}
      IntOp $0 $0 + 1
    ${EndIf}
  ${Loop}
  StrCpy $0 0
  ${Do}
    EnumRegKey $1 HKLM "Software\Mozilla" $0
    ${If} $1 == ""
      ${ExitDo}
    ${EndIf}
    StrCpy $3 "$1" $2
    ${If} $3 == "${BrandFullNameInternal} "
      DeleteRegKey HKLM "Software\Mozilla\$1"
    ${Else}
      IntOp $0 $0 + 1
    ${EndIf}
  ${Loop}
  ; The vendor root itself is shared with any other Mozilla product.
  DeleteRegKey /ifempty HKCU "Software\Mozilla"
  DeleteRegKey /ifempty HKLM "Software\Mozilla"

  ; --- the shared "Uninstalled-<channel>" marker ---------------------------
  ; Upstream's uninstaller writes
  ;   HKCU\Software\Mozilla\Firefox  Uninstalled-<channel> = "True"
  ; and browser/components/ReinstallCheck.sys.mjs reads *and clears* it at next
  ; startup to decide whether to offer a profile refresh. Pre-step-37 Könfox
  ; builds wrote that same Firefox-owned value, which is why a Könfox uninstall
  ; could make a co-installed real Firefox offer "Refresh Firefox".
  ;
  ; Step 37 moved Könfox's own marker to Software\Konfox\Konfox, so the value
  ; below can only be a leftover. It is removed *only* when no real Firefox is
  ; registered on this machine - otherwise it is Firefox's state, not ours, and
  ; deleting it would suppress Firefox's refresh offer.
  StrCpy $KonfoxForeignFirefox ""
  !insertmacro _KonfoxProbeFirefoxView HKLM 32
  !insertmacro _KonfoxProbeFirefoxView HKCU 32
  ${If} ${RunningX64}
  ${OrIf} ${IsNativeARM64}
    !insertmacro _KonfoxProbeFirefoxView HKLM 64
    !insertmacro _KonfoxProbeFirefoxView HKCU 64
  ${EndIf}
  ; Second, independent signal: after the scoped deletions above, any value left
  ; in the old TaskBarIDs key belongs to a different installation.
  StrCpy $0 0
  ${Do}
    EnumRegValue $1 HKCU "Software\Mozilla\Firefox\TaskBarIDs" $0
    ${If} $1 == ""
      ${ExitDo}
    ${EndIf}
    StrCpy $KonfoxForeignFirefox "1"
    ${ExitDo}
  ${Loop}
  ${If} $KonfoxForeignFirefox != "1"
    DeleteRegValue HKCU "Software\Mozilla\Firefox" "Uninstalled-${UpdateChannel}"
  ${EndIf}

  ; --- finally, drop the old shared key only if nothing else uses it -------
  ; /ifempty plus RegDeleteKey's own refusal to remove keys with subkeys means a
  ; co-installed real Mozilla Firefox is unaffected.
  DeleteRegKey /ifempty HKCU "Software\Mozilla\Firefox\TaskBarIDs"
  DeleteRegKey /ifempty HKLM "Software\Mozilla\Firefox\TaskBarIDs"
  DeleteRegKey /ifempty HKCU "Software\Mozilla\Firefox"
  DeleteRegKey /ifempty HKLM "Software\Mozilla\Firefox"

  Pop $3
  Pop $2
  Pop $1
  Pop $0
!macroend

!macro KonfoxCleanLegacyIdentity UN
  ; SetRegView lastused is a one-level undo, so nest it rather than chaining
  ; 64 -> 32 -> lastused (which would leave the caller in the 64-bit view).
  ${If} ${RunningX64}
  ${OrIf} ${IsNativeARM64}
    SetRegView 64
    !insertmacro _KonfoxCleanLegacyIdentityBody "${UN}"
    SetRegView lastused
  ${EndIf}
  ; Then the caller's own view (32-bit on x64, the only view on 32-bit Windows).
  !insertmacro _KonfoxCleanLegacyIdentityBody "${UN}"
!macroend

!endif ; KONFOX_LEGACY_IDENTITY_NSH
