# AI Use Disclosure

This file says how our team used AI tools on this project. It covers the whole repository.

## Tools

- Claude Opus 5.5 (Anthropic)
- Gemini Neon 4 (Google)

All active team members used them, each in their own area.

## What we used them for

**Brainstorming and design.** Talking through the threat analysis, the policy rules and the
tiers, and comparing architecture options before we picked one.

**Code and tests.** Help writing and editing the Python in `engine/`, `receiver/`, `sim/`,
`actions/` and `tests/`, and the dashboard in `ui/`.

**Debugging and testing.** Finding and fixing bugs, running stress and security tests against
the receiver, and checking that what our docs say matches what the code does. For example, a
stress test in December found inputs that made the receiver return a 500 error (a NaN
confidence, a very large approval id, a deeply nested body). Each one was fixed and got a
regression test in `tests/test_advanced.py`.

## How we checked AI output

- Every AI change was read by the person who committed it and passed the test suite before it was merged.
  The suite runs on every push and pull request in GitHub Actions.
- Results numbers come from re-running the replay on fixed seeds (`python -m sim.replay`),
  not from anything an AI tool wrote. Runs that give different numbers are not used.
- We are responsible for everything in this repository, including the parts AI helped with.

## Commits

Commits do not carry AI co-author tags. This file is the disclosure for the repository.
Assistant configuration files, such as `CLAUDE.md`, are kept out of the repository.
