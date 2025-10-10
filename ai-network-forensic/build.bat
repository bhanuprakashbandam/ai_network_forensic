@echo off
echo ========================================
echo SurakshaNetra Build Script
echo ========================================

echo.
echo [1/4] Cleaning previous builds...
call mvn clean
if %errorlevel% neq 0 (
    echo ERROR: Maven clean failed
    pause
    exit /b 1
)

echo.
echo [2/4] Compiling and packaging...
call mvn package -DskipTests
if %errorlevel% neq 0 (
    echo ERROR: Maven package failed
    pause
    exit /b 1
)

echo.
echo [3/4] Creating executable with jpackage...
set APP_NAME=SurakshaNetra
set APP_VERSION=1.0
set MAIN_CLASS=com.forensictool.ai_network_forensic.AiNetworkForensicApplication
set JAR_FILE=target\ai-network-forensic-0.0.1-SNAPSHOT.jar

jpackage ^
    --input target ^
    --name %APP_NAME% ^
    --main-jar ai-network-forensic-0.0.1-SNAPSHOT.jar ^
    --main-class %MAIN_CLASS% ^
    --type exe ^
    --app-version %APP_VERSION% ^
    --description "AI-powered network forensic tool for detecting malicious activities" ^
    --vendor "SurakshaNetra Team" ^
    --win-console ^
    --win-shortcut ^
    --win-menu ^
    --win-dir-chooser ^
    --dest installer

if %errorlevel% neq 0 (
    echo ERROR: jpackage failed
    echo Make sure you have JDK 17+ installed and jpackage is available
    pause
    exit /b 1
)

echo.
echo [4/4] Build completed successfully!
echo.
echo Executable created: installer\%APP_NAME%-%APP_VERSION%.exe
echo.
echo IMPORTANT NOTES:
echo - Run the application as Administrator for network interface access
echo - Ensure Npcap/WinPcap is installed on the target system
echo - The application will start Spring Boot and open browser automatically
echo.
echo Press any key to exit...
pause >nul



