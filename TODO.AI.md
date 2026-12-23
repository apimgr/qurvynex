# TODO.AI.md

## Performance acceptance

- Complete the AI.md PART 16 acceptance run using the specified 120s idle-timeout default: hold 500,000 valid HTTP/1.1 health connections for 3 minutes, then close down to 50,000 at no more than 5,000 per second and complete the 2-minute soak on the same server process. The latest run failed during ramp when a health response timed out at 85,106 of 166,667 connections on generator 0. The host was under heavy shared load (load averages 30.70/52.90/67.34 on 16 CPUs, swap full), so repeat the exact acceptance only on a host able to run it without this contention. Prior runs used a non-default idle timeout and do not satisfy this required run.

## Docker guard alignment

- Update `Makefile` and Docker test launchers to use the exported
  `DOCKER_GUARD` variable and each script's `docker_guard` function, one
  `DOCKER_RUN_ID` per run, eight lowercase hexadecimal names, owner/deadline/run
  labels, random labeled networks, bounded resource caps, and exact trap
  cleanup from current AI.md PARTS 25, 27, and 28. Keep this item until the
  complete container inventory and end-of-task resource checks pass.
