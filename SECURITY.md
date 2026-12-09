# Security policy

otgen is a lab tool that generates industrial protocol traffic. Please report security problems in otgen itself
(for example authentication bypass, remote code execution on the controller or nodes, ways to send traffic outside
the configured safety limits) **privately** through GitHub's
[security advisories](../../security/advisories/new) instead of a public issue.

Please include the otgen version, how to reproduce the problem and its impact. You will get an answer as soon as
possible; fixes are released as a new version together with an advisory.

Out of scope: findings that need administrator access to the controller, traffic that otgen generates on purpose
inside the configured target networks, and vulnerabilities in the devices or firewalls under test.
