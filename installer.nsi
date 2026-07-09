!define APPNAME "Cookie Master"
!define COMPANYNAME "rubait"
!define DESCRIPTION "Secure cookie jar CLI & browser extension manager"
!define VERSIONMAJOR 0
!define VERSIONMINOR 1
!define VERSIONBUILD 0

# Request admin privileges for writing to Program Files and System PATH
RequestExecutionLevel admin

InstallDir "$PROGRAMFILES64\CookieMaster"
OutFile "cookie-master-installer.exe"

# Pages
Page directory
Page instfiles

Section "Install"
  # Kill any running instances of cookie-jar
  DetailPrint "Stopping running instances of cookie-jar..."
  nsExec::ExecToLog 'taskkill /F /IM cookie-jar.exe'

  # Set output path to the installation directory.
  SetOutPath $INSTDIR

  # Store installation folder in registry
  WriteRegStr HKLM "Software\${COMPANYNAME}\${APPNAME}" "InstallDir" "$INSTDIR"

  # Copy CLI binary
  DetailPrint "Copying cookie-jar CLI binary..."
  File "cookie-jar\target\x86_64-pc-windows-msvc\release\cookie-jar.exe"
  
  # Copy extensions
  DetailPrint "Copying browser extensions..."
  CreateDirectory "$INSTDIR\extensions"
  CreateDirectory "$INSTDIR\extensions\chrome"
  File /r "cookie-grabber\*.*"
  
  CreateDirectory "$INSTDIR\extensions\firefox"
  File /r "cookie-grabber-firefox\*.*"

  # Register Firefox extension in registry for auto-load
  DetailPrint "Registering Firefox extension..."
  WriteRegStr HKCU "Software\Mozilla\Firefox\Extensions" "cookie-master@rubait.snowfox" "$INSTDIR\extensions\firefox"

  # Add to System PATH via PowerShell
  DetailPrint "Adding Cookie Master to System PATH..."
  nsExec::ExecToLog 'powershell.exe -Command "$currentPath = [Environment]::GetEnvironmentVariable(\"Path\", \"Machine\"); if ($currentPath -notlike \"*;$INSTDIR*\") { [Environment]::SetEnvironmentVariable(\"Path\", $currentPath + \";$INSTDIR\", \"Machine\") }"'

  # Create Desktop Shortcut for TUI
  DetailPrint "Creating Desktop Shortcut..."
  CreateShortcut "$DESKTOP\Cookie Master.lnk" "$INSTDIR\cookie-jar.exe" "tui"

  # Create Uninstaller
  WriteUninstaller "$INSTDIR\uninstall.exe"

  # Register in Add/Remove Programs
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "DisplayName" "${APPNAME}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "Publisher" "${COMPANYNAME}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "DisplayVersion" "${VERSIONMAJOR}.${VERSIONMINOR}.${VERSIONBUILD}"
SectionEnd

Section "Uninstall"
  # Kill any running instances
  nsExec::ExecToLog 'taskkill /F /IM cookie-jar.exe'

  # Read installation directory from registry
  ReadRegStr $INSTDIR HKLM "Software\${COMPANYNAME}\${APPNAME}" "InstallDir"

  # Unregister Firefox extension
  DeleteRegValue HKCU "Software\Mozilla\Firefox\Extensions" "cookie-master@rubait.snowfox"

  # Remove from System PATH via PowerShell
  nsExec::ExecToLog 'powershell.exe -Command "$path = [Environment]::GetEnvironmentVariable(\"Path\", \"Machine\"); $escapedDir = [Regex]::Escape(\";$INSTDIR\"); $path = $path -replace $escapedDir, \"\"; $path = $path -replace [Regex]::Escape(\"$INSTDIR;\"), \"\"; $path = $path -replace [Regex]::Escape($INSTDIR), \"\"; [Environment]::SetEnvironmentVariable(\"Path\", $path, \"Machine\")"'

  # Delete shortcuts
  Delete "$DESKTOP\Cookie Master.lnk"

  # Delete files and folders
  Delete "$INSTDIR\cookie-jar.exe"
  RMDir /r "$INSTDIR\extensions"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  # Remove registry keys
  DeleteRegKey HKLM "Software\${COMPANYNAME}\${APPNAME}"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}"
SectionEnd
