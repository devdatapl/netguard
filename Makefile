.PHONY: build test demo asan fuzz bench clean

build:
	cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
	cmake --build build

test: build
	./build/netguard_tests

demo: build
	./build/make_pcap demo.pcap
	./build/netguard -r demo.pcap -R rules/default.rules --home-net 10.0.0.0/8 -o alerts.json
	@echo "alerts written to alerts.json"

asan:
	CC=clang CXX=clang++ cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DNETGUARD_SANITIZE=ON -DNETGUARD_FUZZ=ON
	cmake --build build-asan
	./build-asan/netguard_tests

fuzz: asan
	mkdir -p corpus/decoder corpus/rules && cp rules/default.rules corpus/rules/
	./build-asan/fuzz_decoder -max_total_time=60 corpus/decoder
	./build-asan/fuzz_rules -max_total_time=60 corpus/rules

bench: build
	./build/netguard_bench 200000

clean:
	rm -rf build build-asan corpus demo.pcap alerts.json
