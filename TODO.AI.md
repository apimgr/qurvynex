# TODO.AI.md

## Performance acceptance

- Complete the AI.md PART 16 acceptance run on a host with available capacity: hold 500,000 valid HTTP/1.1 health connections for 3 minutes, then close down to 50,000 at no more than 5,000 per second and complete the 2-minute soak on the same server process. The latest `GOGC=1` run passed capacity and server-side soak criteria, but the generator falsely failed its per-shard soak connection check by comparing 16,666 open connections with the global 49,950 minimum.
