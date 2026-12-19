@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT"
cl /nologo /O2 /W3 /Ferkarc.exe src\rkarc.c src\fastdec.c src\fastenc.c src\fpwdec.c src\pwcmdec.c src\ppmdjdec.c src\rolzlegdec.c src\rolzlegenc.c src\bslegdec.c src\bslegenc.c src\ppmdlegdec.c src\rkcrypt.c src\aes_cipher.c src\square_cipher.c src\twofish_cipher.c
if errorlevel 1 exit /b 1
del /Q *.obj 2>NUL
