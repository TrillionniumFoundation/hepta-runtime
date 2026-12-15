.PHONY: kernels test

kernels:
	python3 -B build.py "$(HEPTA_SRC)"
	$(CC) -shared target/locate.o -Wl,-z,noexecstack,-z,relro,-z,now -o target/locate.so

test: kernels
	python3 -B tests.py
