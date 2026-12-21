# Two-stage build: compiler toolchain stays out of the runtime image.
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
      g++ cmake ninja-build libgtest-dev ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
 && cmake --build build \
 && ./build/netguard_tests

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/build/netguard /usr/local/bin/netguard
COPY --from=build /src/rules /etc/netguard/rules
USER nonroot
ENTRYPOINT ["/usr/local/bin/netguard", "-R", "/etc/netguard/rules/default.rules"]
