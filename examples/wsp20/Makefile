CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Werror -Wpedantic -O2 -ffp-contract=off

.PHONY: all test kernels
all: target/wsp20

kernels:
	python3 -B build.py "$(HEPTA_SRC)"

target/wsp20: solve.cpp kernels
	$(CXX) $(CXXFLAGS) solve.cpp target/solve.o -Wl,-z,noexecstack -lcrypto -o $@

test: all
	$(CXX) -shared target/solve.o -Wl,-z,noexecstack -o target/test.so
	python3 -B test.py
