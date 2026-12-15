# portfwd

- Target platform: Ubuntu/Linux (epoll + recvmmsg/sendmmsg path). The dev machine may be Windows without a C toolchain, so builds/tests must be run on Ubuntu.
- Build: `cd src && make` (debug: `make BUILD_MODE=debug`).
- udpfwd regression tests: `cd src && make udpfwd && python3 tests/test_udpfwd_regress.py ./udpfwd`
- Larger UDP datagrams: `CFLAGS=-DUDP_PROXY_DGRAM_CAP=65507 make udpfwd` (default 1472 to keep memory low; oversized datagrams are dropped and counted).
