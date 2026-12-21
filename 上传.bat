@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

where git >nul 2>nul
if errorlevel 1 goto :no_git
git rev-parse --is-inside-work-tree >nul 2>nul
if errorlevel 1 goto :no_repo

set "HAS_REMOTE="
for /f "delims=" %%R in ('git remote 2^>nul') do set "HAS_REMOTE=1"
if not defined HAS_REMOTE goto :no_remote

set "MSG=%~1"
if not defined MSG set /p "MSG=请输入中文提交说明（直接回车使用“更新项目代码”）: "
if not defined MSG set "MSG=更新项目代码"

echo [1/3] 暂存全部改动 ...
git add -A
if errorlevel 1 goto :add_fail

git diff --cached --quiet
if errorlevel 1 goto :do_commit
echo [信息] 没有需要提交的改动，跳过提交。
goto :push

:do_commit
echo [2/3] 提交改动 ...
git commit -m "%MSG%"
if errorlevel 1 goto :commit_fail
goto :push

:push
echo [3/3] 推送到远端 ...
git push
if errorlevel 1 goto :try_upstream
goto :pushed

:try_upstream
echo [信息] 直接 push 失败，尝试首次设置上游：git push -u origin HEAD
git push -u origin HEAD
if errorlevel 1 goto :push_fail

:pushed
echo [完成] 上传成功。
goto :done

:no_git
echo [错误] PATH 中找不到 git。
goto :fail

:no_repo
echo [错误] 当前目录不是 git 仓库。
echo 请先运行 下载.bat 并输入 git 地址，或手动执行 git clone / git init + git remote add origin 地址。
goto :fail

:no_remote
echo [错误] 当前 git 仓库没有配置远端。
echo 请先执行：git remote add origin 你的git地址
goto :fail

:add_fail
echo [错误] git add -A 失败。
goto :fail

:commit_fail
echo [错误] git commit 失败。
goto :fail

:push_fail
echo [错误] git push 失败，请检查网络、远端地址和账号权限。
goto :fail

:fail
if not defined SVCHOOK_NO_PAUSE pause
exit /b 1

:done
if not defined SVCHOOK_NO_PAUSE pause
exit /b 0
