# Contributing

Thanks for looking. One thing about this repository changes what a contribution looks
like, so it comes first.

## This repository is published one way

The code is developed elsewhere and published here as one commit per release. Nothing is
pulled back from this repository. So:

- **A pull request opened here cannot be merged here:** the next release replaces the
  files and would run over it.
- **A commit pushed here disappears** at the next release.

This is not a judgement about outside work. It keeps exactly one copy of the code.

## Bug reports: welcome

Open an issue. Say what you ran (the command line, the image's `rue.cpu` label or your
build flags), against which gNB, core and broker, and what the UE printed. Logs and
pcaps from a test network are welcome; **never post a real SIM's keys or identity**, and
nothing about a real subscriber.

## Code: not accepted for now

This UE is written in a clean room: from the 3GPP specifications, public RFCs and
textbooks only, never from another UE's source.
Tern Labs also offers it under terms other than the AGPL, which needs every line to be
our own. So outside patches are not taken for now, and please do not paste code from
other UE or RAN projects into an issue.

A description of a problem in words, with the spec clause you think applies, is the
most useful thing you can send.
