@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

if "%~1"=="" goto :usage
set "APK=%~1"
if not exist "%APK%" goto :no_apk
if not exist "svcscan.py" goto :missing_script

set "PYTHONUTF8=1"
set "PY=D:\Python313\python.exe"
if not exist "%PY%" set "PY=python"

if not exist "tmp\scan" mkdir "tmp\scan"

echo [1/3] 扫描 APK，生成 hook\svc_targets_generated.c 和 hook\target_info.txt ...
"%PY%" "svcscan.py" "%APK%" --c-out "hook\svc_targets_generated.c" --info-out "hook\target_info.txt" --json "tmp\scan\last_report.json" --text "tmp\scan\last_report.txt"
if errorlevel 1 goto :scan_fail

set "SCAN_PKG="
for /f "usebackq tokens=1,* delims==" %%A in ("hook\target_info.txt") do if "%%A"=="PACKAGE" set "SCAN_PKG=%%B"
if not defined SCAN_PKG echo [警告] 未能从 APK 解析包名，注入so.bat 需要手动指定包名。
if defined SCAN_PKG echo [扫描] 解析到包名: %SCAN_PKG%

echo [2/3] 编译 libsvchook.so 和 libsvcseccomp.so（arm64-v8a）...
call "hook\build_arm64.bat"
if errorlevel 1 goto :compile_fail

echo [3/3] 全部完成。
echo 目标表: hook\svc_targets_generated.c
echo 目标信息: hook\target_info.txt
echo 生成的库: hook\libsvchook.so、hook\libsvcseccomp.so
echo 详细报告: tmp\scan\last_report.txt
echo.
echo 接下来运行 注入so.bat 即可把新库注入手机。
goto :done

:usage
echo 用法：把要扫描的 APK 文件拖到本脚本上，或运行：
echo   编译hook.bat "D:\某个目录\app.apk"
goto :fail

:no_apk
echo [错误] 找不到 APK 文件: %APK%
goto :fail

:missing_script
echo [错误] 找不到 svcscan.py，请在项目根目录运行本脚本。
goto :fail

:scan_fail
echo [错误] 扫描失败，请查看上面的错误输出。
goto :fail

:compile_fail
echo [错误] 编译失败，请查看上面的编译输出。
echo 注意：hook 下的 .so 可能还是上一次成功编译的旧库，请修复后重新运行本脚本。
goto :fail

:fail
if not defined SVCHOOK_NO_PAUSE pause
exit /b 1

:done
if not defined SVCHOOK_NO_PAUSE pause
exit /b 0
