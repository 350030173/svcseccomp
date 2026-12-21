@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

rem 把设备端实时保存的 /data/local/tmp/svc/svc.txt 拉到项目根目录 svc.txt。
rem 可在应用运行期间随时运行；不会停止设备端日志写入。
set "DEVLOG=/data/local/tmp/svc/svc.txt"
set "LOCALLOG=%~dp0svc.txt"

where adb >nul 2>nul
if errorlevel 1 goto :no_adb

set "SERIAL="
if defined ANDROID_SERIAL set "SERIAL=%ANDROID_SERIAL%"
if defined SERIAL goto :serial_ready
set "COUNT=0"
for /f "skip=1 tokens=1,2" %%A in ('adb devices 2^>nul') do (
  if "%%B"=="device" (
    set /a COUNT+=1
    set "SERIAL=%%A"
  )
)
if "%COUNT%"=="0" goto :no_device
if %COUNT% GTR 1 (
  set "SERIAL="
  set /p "SERIAL=检测到多个设备，请输入要提取日志的设备序列号: "
)
:serial_ready
if not defined SERIAL goto :no_device

adb -s %SERIAL% shell "test -f %DEVLOG%" >nul 2>nul
if errorlevel 1 goto :no_file

echo [信息] 设备序列号: %SERIAL%
echo [信息] 拉取设备日志 %DEVLOG% ...
adb -s %SERIAL% pull "%DEVLOG%" "%LOCALLOG%"
if errorlevel 1 goto :pull_fail
echo.
echo 已保存到: %LOCALLOG%
echo 设备端日志写入仍在继续；下次需要最新内容时再次运行本脚本。
goto :done

:no_adb
echo [错误] PATH 中找不到 adb。
goto :fail

:no_device
echo [错误] 没有找到状态为 device 的手机。
echo 请检查 USB 连接/授权弹窗，或先设置环境变量 ANDROID_SERIAL=设备序列号 再运行。
goto :fail

:no_file
echo [错误] 设备上找不到 %DEVLOG%。
echo 请先运行 注入so.bat，并确认 SAVE_LOG=1。
goto :fail

:pull_fail
echo [错误] 拉取失败，请检查设备连接后重试。
goto :fail

:fail
if not defined SVCHOOK_NO_PAUSE pause
exit /b 1

:done
if not defined SVCHOOK_NO_PAUSE pause
exit /b 0
