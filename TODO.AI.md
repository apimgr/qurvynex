# TODO.AI.md

## Performance acceptance harness

- Run the connection generator in one or more containers separate from the server container, with generator source addresses covered by the server allowlist.
- Write a report outside the repository with server and generator CPU, memory, file-descriptor limits, kernel connection settings, connection count, and request rate.
- Measure 1% baseline and hold p99 health-request latency; enforce the 2x limit and the 99.9% established-and-valid connection threshold.
- Measure server RSS, open file descriptors, and goroutine count after warm-up; enforce the 10% stability limit with no rising trend.
- Complete the 500,000-connection 30-minute capacity run and the separate 24-hour soak run after the harness meets the full acceptance contract in AI.md PART 16.
