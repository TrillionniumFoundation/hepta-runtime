CXX ?= g++
.PHONY: all test replay

all:
	python3 -B build.py "$(HEPTA_SRC)"
	$(CXX) -shared target/thin.o -Wl,-z,noexecstack -o target/robust.so

target/check.so: reference.cpp
	mkdir -p target
	$(CXX) -std=c++17 -Wall -Wextra -Werror -O2 -shared -fPIC $< -o $@

test: all target/check.so
	python3 -B test.py

replay: test
	OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 -B replay_bound.py "$(UTILITY)" "$(SAMPLE)" >target/result.json
	cmp result.json target/result.json
