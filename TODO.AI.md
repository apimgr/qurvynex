# TODO.AI.md

## Performance acceptance harness

- Complete the 500,000-connection 30-minute capacity run and the separate 24-hour soak run after the harness meets the full acceptance contract in AI.md PART 16.

## Runtime specification gaps

- Replace `healthcheck_self`'s database ping with the PART 18 loopback HTTP request to the actually bound listener. The scheduler is constructed before the HTTP server binds, so the listener URL must be wired into the task after bind without permitting proxy use; accept only 200 or maintenance 503 and enforce the fixed 10-second timeout.
- Complete PART 11 security event delivery to the configured `security.log` format. `FormatFail2ban`/`FormatCEF` currently have no production caller, and the required Fail2ban sample says `Failed login attempt` while the formatter test says `Failed authentication attempt`; define and use event names matching the failregex, then ship the corresponding operator filter/jail documentation. Do not change Fail2ban or firewall state.
