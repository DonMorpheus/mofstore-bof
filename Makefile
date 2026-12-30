CC = x86_64-w64-mingw32-gcc

# Strict COFF flags: no CRT builtins, no stack protector cookie helpers, no stack probing
# for large frames (all big buffers are HeapAlloc'd on the process heap).
CFLAGS := -c -Os -fno-builtin -fno-stack-protector -fno-ident \
          -std=gnu11 -Wall -Wno-unused-parameter -Wno-unused-variable

.PHONY: all clean

all: dist/mofstore.x64.o

dist/mofstore.x64.o: src/mofstore.c
	@mkdir -p dist
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f dist/*.o
