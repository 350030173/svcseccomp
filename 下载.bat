@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

rem ============================================================
rem   下载：先从 Gitee 拉取，再从 GitHub 拉取
rem ============================================================

where git >nul 2>nul
if errorlevel 1 goto :no_git
git rev-parse --is-inside-work-tree >nul 2>nul
if errorlevel 1 goto :no_repo

call :ensure_remote origin https://gitee.com/wesleyxu123/monitor_svc.git
call :ensure_remote github git@github.com:350030173/svcseccomp.git

git diff --quiet >nul 2>nul
if errorlevel 1 goto :dirty
git diff --cached --quiet >nul 2>nul
if errorlevel 1 goto :dirty

echo ---- Gitee (origin) ----
git fetch origin --prune
if errorlevel 1 goto :gitee_fail
git merge --no-edit origin/main
if errorlevel 1 goto :gitee_merge_fail
echo [成功] Gitee 已更新。
goto :gitee_ok

:gitee_fail
echo [失败] Gitee 拉取失败（网络问题）。
echo        仍会继续尝试 GitHub。
goto :pull_github

:gitee_merge_fail
echo [失败] 合并 Gitee 更新时有冲突，已中止。
echo        请手动处理：git status   然后 git merge --abort
goto :fail

:gitee_ok

:pull_github
echo.
echo ---- GitHub (github) ----
git fetch github --prune
if errorlevel 1 goto :github_fail
git merge --no-edit github/main
if errorlevel 1 goto :github_merge_fail
echo [成功] GitHub 已更新。
echo.
echo [完成] 下载/更新成功。
git status --short
goto :done

:github_fail
echo [失败] GitHub 拉取失败（网络问题）。
echo        稍后可单独重试：git fetch github && git merge github/main
goto :fail

:github_merge_fail
echo [失败] 合并 GitHub 更新时有冲突，已中止。
echo        请手动处理：git status   然后 git merge --abort
goto :fail

:dirty
echo [错误] 工作区有未提交的改动，为避免冲突已停止。
echo 请先运行 上传.bat 提交，或自行处理后再试。
git status --short
goto :fail

:no_git
echo [错误] PATH 中找不到 git。
goto :fail

:no_repo
echo [错误] 当前目录不是 git 仓库。
echo 请手动克隆后重试：
echo    git clone https://gitee.com/wesleyxu123/monitor_svc.git
echo    git remote add github git@github.com:350030173/svcseccomp.git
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
