# TODO.AI.md

## Performance acceptance

- Complete the AI.md PART 16 acceptance run using the specified 120s idle-timeout default: hold 500,000 valid HTTP/1.1 health connections for 3 minutes, then close down to 50,000 at no more than 5,000 per second and complete the 2-minute soak on the same server process. The per-shard 99.9% connection threshold has been corrected; prior runs used a non-default idle timeout and do not satisfy this required run.
