CXX ?= g++
CXXFLAGS ?= -O2 -Wall -Wextra -Wpedantic -Werror
LDLIBS = -lcrypto
OBJECTS = target/w19_joint.o target/w17_choose.o target/w17_exchange.o

.PHONY: all kernels test
all: target/wsp19 target/wsp19-forward

kernels:
	python3 -B compile.py "$(HEPTA_SRC)"

target/wsp19: review.cpp core.hpp kernels
	$(CXX) -std=c++17 $(CXXFLAGS) $< $(OBJECTS) -Wl,-z,noexecstack $(LDLIBS) -o $@

target/wsp19-forward: forward.cpp core.hpp kernels
	$(CXX) -std=c++17 $(CXXFLAGS) -ffp-contract=off $< $(OBJECTS) target/w19_minimax.o -Wl,-z,noexecstack $(LDLIBS) -o $@

test: all
	python3 -B test.py
	$(CXX) -shared -Wl,-z,noexecstack target/w19_minimax.o -o target/minimax-test.so
	python3 -B forward_test.py
