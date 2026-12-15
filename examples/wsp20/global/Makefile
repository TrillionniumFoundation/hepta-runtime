CXX ?= g++
.PHONY: all test replay kernels

all: target/global.so

kernels:
	python3 -B build.py "$(HEPTA_SRC)"

target/global.so: kernels
	$(CXX) -shared target/global.o -Wl,-z,noexecstack -o $@

test: all
	python3 -B test.py

replay: test
	OPENBLAS_NUM_THREADS=1 python3 -B verify.py "$(UTILITY)" "$(SAMPLE)"
