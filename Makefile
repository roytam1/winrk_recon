CC = gcc
CFLAGS = -std=c89 -pedantic -O2

SRCS = src/rkarc.c src/fastdec.c src/fastenc.c src/fpwdec.c src/pwcmdec.c src/ppmdjdec.c src/rolzlegdec.c src/rolzlegenc.c src/bslegdec.c src/bslegenc.c src/ppmdlegdec.c src/rkcrypt.c src/aes_cipher.c src/square_cipher.c src/twofish_cipher.c
HDRS = src/fastdec_tables.h src/fastenc.h src/fpwdec_tables.h src/fpwdec.h src/pwcmdec_tables.h src/rolzlegdec.h src/rolzlegenc.h src/bslegdec.h src/bslegenc.h src/bsleg_tables.h src/ppmdlegdec.h src/ppmdlegenc.h src/rkcrypt.h src/aes_cipher.h src/square_cipher.h src/twofish_cipher.h src/textfmt.h

all: rkarc.exe

rkarc.exe: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o rkarc.exe $(SRCS)

test: rkarc.exe
	python tests/test_rkarc.py

clean:
	cmd /C del /Q rkarc.exe src\*.o src\*.obj 2>NUL || exit /B 0
