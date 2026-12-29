# Reporting a security problem

This policy covers Hexcrew and the code in this repository. Hexcrew itself is not released yet, so for now most reports
can only be about the files here.

**How to report.** Open the [Security tab](https://github.com/gerasimovar2r-blip/hexcrew-security/security) of this
repository and press "Report a vulnerability" (you need a GitHub account for this). Only you and the developer of
Hexcrew see the report. Please do not open a public issue about it: everybody could read it before there is a fix.

**What to write.**

- What you found, and where: in which file here, or in which part of Hexcrew.
- The steps to reproduce it.
- What an attacker needs first (an invitation, a login, access to the same network) and what they gain.

**What happens then.** The goal is an answer within 7 days after the report. When the problem gives somebody a login, a
secret, source code or messages that they should not have, lets them change the main branch without a review, or lets
them run a command, the goal is also a fix or a plan within 30 days after the report. These are goals and not promises:
one person maintains the project. Please wait for the fix before you publish the details, so that nobody can exploit the
problem in the meantime. If there is no fix after 90 days, you are free to publish the details.

**What is not a security problem:** the places where the protection ends by design. The lines "Where it ends" and the
last part of [THREAT-MODEL.md](THREAT-MODEL.md) list them. A way past one of the protections in that file, for example a
way out of the sandbox in which the tests run, is a problem: please report it.
