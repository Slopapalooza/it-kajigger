@echo off
rem Research only (rerun R2): builds aicall.exe into out\ with MIDL and the MSVC compiler (Visual Studio Build Tools).
setlocal
set VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat
if not exist "%VCVARS%" ( echo vcvars64.bat not found & exit /b 1 )
call "%VCVARS%" >nul || exit /b 1
cd /d "%~dp0"
if not exist out mkdir out
midl /nologo /env x64 /target NT100 /out out /h appinfo_h.h /client stub /server none appinfo.idl || exit /b 1
cl /nologo /W3 /O2 /MT /DUNICODE /D_UNICODE /Iout aicall.c out\appinfo_c.c /Fe:out\aicall.exe /Fo:out\ rpcrt4.lib user32.lib || exit /b 1
echo built out\aicall.exe
rem sessmap.exe (rerun R2 variant N1): second logon session and per-session drive remap.
cl /nologo /W3 /O2 /MT /DUNICODE /D_UNICODE sessmap.c /Fe:out\sessmap.exe /Fo:out\ advapi32.lib shell32.lib ole32.lib || exit /b 1
echo built out\sessmap.exe
