@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

where git >nul 2>nul
if errorlevel 1 goto :no_git
git rev-parse --is-inside-work-tree >nul 2>nul
if not errorlevel 1 goto :existing

rem 不是 git 仓库：允许用参数或交互输入 git 地址来初始化。
set "URL=%~1"
if not defined URL set /p "URL=当前目录不是 git 仓库，请输入 git 地址（直接回车取消）: "
if not defined URL goto :cancel

echo [1/4] 初始化仓库并配置远端 ...
git init
if errorlevel 1 goto :fail
git remote add origin "%URL%"
if errorlevel 1 goto :fail

echo [2/4] 拉取远端内容 ...
git fetch origin
if errorlevel 1 goto :fetch_fail
git remote set-head origin -a >nul 2>nul
set "BR="
for /f "delims=" %%B in ('git symbolic-ref --short refs/remotes/origin/HEAD 2^>nul') do set "BR=%%B"
if defined BR set "BR=%BR:origin/=%"
if not defined BR set "BR=main"

echo [3/4] 检出分支 %BR% ...
git checkout -B %BR% origin/%BR%
if errorlevel 1 goto :try_master
goto :pulled

:try_master
echo [提示] 没有 origin/%BR%，尝试 origin/master ...
git checkout -B master origin/master
if errorlevel 1 goto :checkout_fail
goto :pulled

:existing
echo [1/2] 拉取远端更新 ...
git pull --rebase
if errorlevel 1 goto :pull_fail

:pulled
echo [完成] 下载/更新成功。
git status --short
goto :done

:cancel
echo [取消] 未输入 git 地址。
goto :fail

:no_git
echo [错误] PATH 中找不到 git。
goto :fail

:fetch_fail
echo [错误] 无法从远端 %URL% 获取内容，请检查地址、网络和权限。
goto :fail

:checkout_fail
echo [错误] 无法检出远端默认分支，请检查仓库默认分支名称。
goto :fail

:pull_fail
echo [错误] git pull --rebase 失败，可能本地有未提交改动或冲突。
goto :fail

:fail
if not defined SVCHOOK_NO_PAUSE pause
exit /b 1

:done
if not defined SVCHOOK_NO_PAUSE pause
exit /b 0
