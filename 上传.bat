@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

rem ============================================================
rem   上传：先同步到 Gitee，再同步到 GitHub
rem ============================================================

where git >nul 2>nul
if errorlevel 1 goto :no_git
git rev-parse --is-inside-work-tree >nul 2>nul
if errorlevel 1 goto :no_repo

call :ensure_remote origin https://gitee.com/wesleyxu123/monitor_svc.git
call :ensure_remote github git@github.com:350030173/svcseccomp.git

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

:push
echo [3/3] 推送：先 Gitee，再 GitHub ...
echo.
echo ---- Gitee (origin) ----
git push origin main
if errorlevel 1 goto :gitee_fail
echo [成功] Gitee 已同步。
goto :gitee_ok

:gitee_fail
echo [失败] Gitee 推送失败（网络或凭据问题）。
echo        仍会继续尝试 GitHub，稍后可单独重试：git push origin main
set "GITEE_FAIL=1"
goto :push_github

:gitee_ok
set "GITEE_FAIL="

:push_github
echo.
echo ---- GitHub (github) ----
git push github main
if errorlevel 1 goto :github_fail
echo [成功] GitHub 已同步。
echo.
echo [完成] 两个平台均已同步。
goto :done

:github_fail
echo [失败] GitHub 推送失败（网络或凭据问题）。
echo        稍后可单独重试：git push github main
echo.
echo [提示] 上传未完全成功，请按上面的提示重试失败的一端。
goto :fail

:no_git
echo [错误] PATH 中找不到 git。
goto :fail

:no_repo
echo [错误] 当前目录不是 git 仓库。
echo 请先运行 下载.bat，或手动执行 git clone 后重试。
goto :fail

:add_fail
echo [错误] git add -A 失败。
goto :fail

:commit_fail
echo [错误] git commit 失败。
goto :fail

:fail
if not defined SVCHOOK_NO_PAUSE pause
exit /b 1

:done
if not defined SVCHOOK_NO_PAUSE pause
exit /b 0

rem 确保远端存在，不存在则添加。
:ensure_remote
git remote get-url %1 >nul 2>nul
if not errorlevel 1 goto :eof
git remote add %1 %2
if errorlevel 1 echo [提示] 添加远端 %1 失败，请手动执行：git remote add %1 %2
goto :eof
