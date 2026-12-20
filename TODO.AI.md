# TODO.AI.md

## Performance acceptance

- Complete the AI.md PART 16 acceptance run on a host with available capacity: hold 500,000 valid HTTP/1.1 health connections for 3 minutes, then close down to 50,000 at no more than 5,000 per second and complete the 2-minute soak on the same server process. The latest `GOGC=2`, 8-server-CPU, 1-generator-CPU-per-shard run reached 500,000 and passed latency, but failed the no-steady-RSS-growth criterion: RSS rose from 9.83 GiB to 10.24 GiB during the hold.
