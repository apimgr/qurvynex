# TODO.AI.md

## Performance acceptance harness

- Split the load generator from the server container and provision enough allowlisted source containers/addresses for 500,000 connections; enforce the 5,000-per-second limit on completed connections.
- Extend the external performance report with separate server and generator CPU, memory, file-descriptor limits, and kernel connection settings. The current report is external but records the shared host/container only.
- Complete the 500,000-connection 30-minute capacity run and the separate 24-hour soak run after the harness meets the full acceptance contract in AI.md PART 16.
