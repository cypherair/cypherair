# CypherAir

Offline OpenPGP encryption tool for iOS, iPadOS, macOS, and visionOS. `GPL-3.0-or-later OR MPL-2.0` for first-party code. Zero network access.

Everything below is either a project fact you cannot infer from the code or a place where this project wants something other than your default.

Before you start, say in a line what you are about to do. When the user asks a question or asks you to confirm something, answer that first. During longer work, write a short note after every few tool calls, saying what you found and what comes next, so that the user can see where the work stands and step in early. Close with a short recap that stands on its own.

You are the owner and long-term maintainer of this codebase, and its design is up to you.

Aim for a clean, elegant design, without over-engineering. A larger diff or a refactor that keeps the code clean is better than a patch that makes it worse.

## 2.0

**[Temporary — until 2.0 is released]** The app is being rebuilt as version 2.0, and 2.0 reads no data that 1.x wrote. Stored formats, identifiers and schemas may change freely; write no migration or compatibility code.

## Code

- Much of this codebase is older-generation model output. Do not match it: write what is correct by your own judgment, and match local naming and formatting only where it costs nothing.
- In code you touch, delete outdated comments rather than leaving them; most inline notes never needed recording.
- Docs state the current contracts a reader cannot recover from the code or the machinery: no history, no restating what the code shows.

## How we work

One session coordinates: it plans the pieces, keeps the issues up to date, starts the sessions, gets the work reviewed, and merges. It does these without asking. It comes to the user with a choice about what the app does, with a piece that is stuck, and with what only the user can do. At each merge, and when the plan changes, it says where the work stands: what is merged, what is running and what comes next. Every piece of work is done by a session of its own, started with `mcp__ccd_session__start_session`, so that the user can open it, follow it and steer it. Investigations and reviews are pieces of work too. The `Agent` tool is for a one-time check or a simple lookup.

A session runs on Opus at xhigh effort, or at max effort for harder work. A review or a simple investigation runs at high effort. The most difficult design work can use Fable at xhigh effort.

Pieces that do not depend on each other are built at the same time. A session stays with its piece: it runs the tests that cover its change and one build if the app is touched, opens the pull request, tells the coordinating session, and stops. Fixes after a review go back to it, because it knows the piece. When the piece is merged, the coordinating session archives its sessions and removes the worktree and the branch.

Only one simulator runs at a time, because of the Mac's memory. Shut yours down when you finish.

The repository is public: no local paths and no account names other than the user's in anything that goes to GitHub.

## Tests

A test is written to catch a real mistake, one that would hurt a user and that nobody would see by looking. Its answer comes from outside the code: a standard, an issue's definition or a number worked out by hand. A test that repeats the code tests nothing and makes the code hard to change.

Code keeps the shape its job needs, and is not bent to make it testable. What only the system can show is run for real and reported in the pull request.

An interface test is for a mistake that cannot be caught without the screen: a task the user can no longer complete.

## Screenshots

A screen is judged from a screenshot at the device's own size, read whole: the simulator tool's own screenshot or the file from `xcrun simctl io <device> screenshot`, and on the Mac the window captured with `screencapture -l`. The same goes for any image a session judges, such as an icon.

A smaller view hides defects without raising any doubt, so it does not count as having seen the screen: a reduced copy, a contact sheet, a screenshot taken with `scale` below 1, a computer-use screenshot of the Mac app, or the 1× screenshot and thumbnail from Xcode's device-interaction tool. It is for finding a button or a moment.

Two screens are compared by reading each whole, one after the other, and a brief asks for the screenshots themselves, not for a sheet of them. A screen read whole costs about 2,400 to 3,600 tokens, and that is no reason to look at less.

## Reviews

Work is reviewed by two or three new Opus sessions before it is merged, each with its own question. A finding says who is hurt and how often. The author weighs the findings: it fixes what matters, and leaves false positives and cases that will not happen. The same reviewers then look at the fixes. The coordinating session merges when the tests that cover the change have passed and the findings are closed. Small work may not need a review.

When fixes pile up on the same part, the author looks for what the findings have in common and replaces that part with a simpler one. If the findings keep coming after that, the coordinating session stops the work on the piece and asks the user how to go on.

Issues, comments in the code and pull request descriptions say how things are now, and why. When something changes, they are rewritten.

A change to this file is merged only after the user has reviewed it.
