CXX ?= g++
.PHONY: all test replay

all:
	python3 -B build.py "$(HEPTA_SRC)"
	$(CXX) -shared target/reach.o -Wl,-z,noexecstack -o target/reach.so

test: all
	python3 -B test.py

replay: test
	OPENBLAS_NUM_THREADS=1 python3 -B replay.py "$(R20)" "$(SAMPLE)" "$(DAYDIR)" >target/result.json
	cmp result.json target/result.json
