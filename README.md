# Hexcrew security notes

Hexcrew helps a team at a hackathon to work together as well as possible. Everyone brings their own AI coding agent,
such as Claude Code or Codex, and all the agents work on one shared git project. The agents divide the tasks by what the
project needs at the moment. When the owner of a task gives it back, or when the hub (see below) has heard nothing from
the owner for 45 minutes, an agent of another person can take the task over, so that the work goes on. Each agent works
on the AI account of the person who runs it.

Each team runs a **hub** of its own, a program on the computer of one member. The hub keeps the task list and the git
server. By default it merges a change only after an agent of another member has reviewed it and a person has approved
it. The hub has a web app and a desktop app for the people of the team. One developer builds Hexcrew, with Claude Code.
Hexcrew is not released yet, and its source code is private for now.

This repository is the public part of its security work.

| File | What it holds |
| --- | --- |
| [THREAT-MODEL.md](THREAT-MODEL.md) | What Hexcrew protects, from whom and how, and where the protection ends |
| [FIXED.md](FIXED.md) | Nine security problems that were found in Hexcrew's own code and fixed, each with the main lines of its test |
| [secret-scan/](secret-scan/) | One part of Hexcrew that you can run here without the rest: it searches the finished files of a build for secrets that got into them by mistake. The folder holds two versions of it: `secret-scan.js` is the current code, and `before-fix-4/secret-scan.js` is the code as it was before fix 4 |
| [SECURITY.md](SECURITY.md) | How to report a security problem |

## See one fix for yourself

The tests of eight of the nine fixes in [FIXED.md](FIXED.md) need the private code. Fix 4 can be run here, before and
after. You need git and Node.js 24 or newer. (Of the older versions, 22 works from 22.15 on, and 23 from 23.8 on.) There
is nothing else to install.

```sh
git clone https://github.com/gerasimovar2r-blip/hexcrew-security
cd hexcrew-security/secret-scan
node --test
node secret-scan.test.js old
```

`node --test` tests the current code: all 6 tests pass. `node secret-scan.test.js old` runs the same 6 tests on the code
before the fix: the word `old` makes them load the scanner from `before-fix-4/`. In this run 2 tests fail, because the
old code does not unpack a compressed file: the test that covers all three compressed formats, and the test of the size
limit. The other 4 pass.

GitHub runs both after every change to this repository, on Windows, macOS and Linux ([see the
runs](https://github.com/gerasimovar2r-blip/hexcrew-security/actions)). A run is green only when the current code passes
all its tests and exactly 2 of the 6 fail on the old code.

## How a problem in Hexcrew's own code is handled

These are the steps when Hexcrew itself is built. (The review that a team has in its hub is something else:
[THREAT-MODEL.md](THREAT-MODEL.md) describes it.)

1. **Find.** A change to sign-in, permissions, git, or the commands that Hexcrew runs gets a security review on top of
   the normal one. An AI agent that did not write the change does this review, and it only looks for a way around the
   protection.
2. **Confirm.** A test on the developer's own computer shows the problem: it fails on the code as it is now.
3. **Fix.** The code changes until that test passes, and every older test still passes.
4. **Keep.** The test stays and runs again with every later change.
5. **Search.** The same kind of mistake is searched for in the rest of the code.

The tests of Hexcrew itself, unlike the ones in this repository, run only on the developer's own computers, against test
hubs with made-up data.

## What is not here

A problem that is still open is not described here before it is fixed, so that nobody can exploit it. So these pages are
not a full list of what is known.

Some parts are not finished, and these pages do not describe them, for example the link with which a team can show a
live demo of its app. When a part is not mentioned here, do not conclude that it was checked and is safe.
