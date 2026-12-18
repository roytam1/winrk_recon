CC = gcc
CFLAGS = -std=c89 -pedantic -O2

SRCS = src/rkarc.c src/fastdec.c src/fastenc.c src/fpwdec.c src/pwcmdec.c src/ppmdjdec.c src/rolzlegdec.c src/bslegdec.c src/ppmdlegdec.c
HDRS = src/fastdec_tables.h src/fastenc.h src/fpwdec_tables.h src/fpwdec.h src/pwcmdec_tables.h src/rolzlegdec.h src/bslegdec.h src/ppmdlegdec.h

all: rkarc.exe

rkarc.exe: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o rkarc.exe $(SRCS)

clean:
	cmd /C del /Q rkarc.exe src\*.o src\*.obj 2>NUL || exit /B 0
