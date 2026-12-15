CXX ?= g++

.PHONY: all test replay
all:
	mkdir -p target
	cp ../global/build.py ../global/w20_global.hepta ../global/controller.py target/
	python3 -B target/build.py "$(HEPTA_SRC)"
	$(CXX) -shared target/target/global.o -Wl,-z,noexecstack -o target/target/global.so

test: all
	python3 -B test.py

replay: test
	OPENBLAS_NUM_THREADS=1 python3 -B audit.py "$(R20)" "$(SAMPLE)" "$(DAYDIR)" >target/result.json
	cmp result.json target/result.json
