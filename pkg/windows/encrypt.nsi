!include "MUI.nsh"
!include x64.nsh

!define MUI_ABORTWARNING
!define MUI_ICON   "${NSISDIR}\Contrib\Graphics\Icons\modern-install.ico"
!define MUI_UNICON "${NSISDIR}\Contrib\Graphics\Icons\modern-uninstall.ico"

!define STAGE_DIR "${__FILEDIR__}\..\..\stage"

!define PRODUCT_NAME       "encrypt"
!ifndef PRODUCT_VERSION
!define PRODUCT_VERSION    "2027.01"
!endif
!ifndef VI_PRODUCT_VERSION
!define VI_PRODUCT_VERSION "2027.1.0.0"
!endif
!define PRODUCT_PUBLISHER  "albinoloverats ~ Software Development"
!define PRODUCT_WEB_SITE   "https://albinoloverats.net/projects/encrypt"
!define PRODUCT_DIR_REGKEY "Software\Microsoft\Windows\CurrentVersion\App Paths\encrypt.exe"
!define PRODUCT_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
!define EXPLORER_CONTEXT   "*\shell\Encrypt/Decrypt"
!define EXPLORER_COMMAND   "command"

SetCompressor     lzma
Name              "${PRODUCT_NAME}"
OutFile           "${PRODUCT_NAME}-${PRODUCT_VERSION}-install.exe"
InstallDir        "$PROGRAMFILES\${PRODUCT_NAME}"
InstallDirRegKey  HKLM "${PRODUCT_DIR_REGKEY}" ""
ShowInstDetails   show
ShowUnInstDetails show

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${STAGE_DIR}\docs\GNU_GPLv3_LICENSE.txt"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "British"
!insertmacro MUI_RESERVEFILE_INSTALLOPTIONS

VIProductVersion "${VI_PRODUCT_VERSION}"
VIAddVersionKey /LANG=${LANG_BRITISH} "ProductName"      "${PRODUCT_NAME}"
VIAddVersionKey /LANG=${LANG_BRITISH} "Comments"         "encrypt is a simple, cross platform utility for securing your personal files"
VIAddVersionKey /LANG=${LANG_BRITISH} "CompanyName"      "${PRODUCT_PUBLISHER}"
VIAddVersionKey /LANG=${LANG_BRITISH} "LegalCopyright"   "Copyright (c) 2004-2026, ${PRODUCT_PUBLISHER}"
VIAddVersionKey /LANG=${LANG_BRITISH} "FileDescription"  "Installer for ${PRODUCT_NAME} version ${PRODUCT_VERSION}"
VIAddVersionKey /LANG=${LANG_BRITISH} "FileVersion"      "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=${LANG_BRITISH} "ProductVersion"   "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=${LANG_BRITISH} "InternalName"     "${PRODUCT_NAME}"
VIAddVersionKey /LANG=${LANG_BRITISH} "LegalTrademarks"  "Copyright (c) 2004-2026, ${PRODUCT_PUBLISHER}"
VIAddVersionKey /LANG=${LANG_BRITISH} "OriginalFilename" "${PRODUCT_NAME}-${PRODUCT_VERSION}-install.exe"

Function .onInit
	${If} ${RunningX64}
		StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCT_NAME}"
	${Else}
		MessageBox MB_OK|MB_ICONEXCLAMATION \
			"${PRODUCT_NAME} is now 64-bit and, as such, will not install of 32-bit versions of Windows."
		Abort
	${EndIf}

	ReadRegStr $R0 HKLM "${PRODUCT_UNINST_KEY}" "UninstallString"
	StrCmp $R0 "" done

	nsExec::ExecToStack '"$SYSDIR\tasklist.exe" /FI "IMAGENAME eq ${PRODUCT_NAME}.exe" /FO CSV /NH'
	Pop $R0
	Pop $R1
	StrCmp $R0 "0" processCheckSucceeded
	MessageBox MB_OK|MB_ICONSTOP \
		"Could not check whether ${PRODUCT_NAME} is running. $\n$\n$R1"
	Abort

	processCheckSucceeded:
	StrCpy $R0 $R1 1
	StrCmp $R0 '"' processRunning notRunning

	processRunning:
	MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION \
		"${PRODUCT_NAME} is currently running. $\n$\nClick `OK` to continue or `Cancel` to cancel this upgrade." \
		IDOK stopRunning
	Abort
	stopRunning:
	nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /IM "${PRODUCT_NAME}.exe"'
	Pop $R0
	Pop $R1
	StrCmp $R0 "0" notRunning
	MessageBox MB_OK|MB_ICONSTOP \
		"Could not stop ${PRODUCT_NAME}. $\n$\n$R1"
	Abort

	notRunning:

	MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION \
		"${PRODUCT_NAME} is already installed. $\n$\nClick `OK` to remove the previous version or `Cancel` to cancel this upgrade." \
		IDOK uninst
	Abort

	uninst:
	ClearErrors
	Exec $INSTDIR\uninst.exe

	done:
FunctionEnd

Section -encrypt
	SetOutPath "$INSTDIR"
	SetOverwrite on
	File /r "${STAGE_DIR}\*"
	CreateShortCut "$SMPROGRAMS\encrypt.lnk" "$INSTDIR\encrypt.exe"
SectionEnd

Section -Post
	WriteUninstaller "$INSTDIR\uninst.exe"
	WriteRegStr HKLM "${PRODUCT_DIR_REGKEY}" ""                 "$INSTDIR\encrypt.exe"
	WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayName"      "${PRODUCT_NAME}"
	WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "UninstallString"  "$INSTDIR\uninst.exe"
	WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayIcon"      "$INSTDIR\encrypt.exe"
	WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayVersion"   "${PRODUCT_VERSION}"
	WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "URLInfoAbout"     "${PRODUCT_WEB_SITE}"
	WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "Publisher"        "${PRODUCT_PUBLISHER}"
	WriteRegStr HKCR "${EXPLORER_CONTEXT}\${EXPLORER_COMMAND}" "" '$INSTDIR\encrypt.exe "%1"'
SectionEnd

Function un.onInit
	MessageBox MB_ICONQUESTION|MB_YESNO|MB_DEFBUTTON2 "Are you sure you want to completely remove ${PRODUCT_NAME} and all of its components?" IDYES +2
	Abort
FunctionEnd

Section Uninstall
	RMDir /r "$INSTDIR"
	Delete "$SMPROGRAMS\encrypt.lnk"
	DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"
	DeleteRegKey HKCR "${EXPLORER_CONTEXT}"
	DeleteRegKey HKLM "${PRODUCT_DIR_REGKEY}"
	SetAutoClose false
SectionEnd
