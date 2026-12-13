# Contributing

This repository is an export of a private development repository. Issues and pull requests are welcome; accepted changes are applied in development and re-exported, so a pull request may be closed after its change lands in a later export.

Before submitting, run `node ci/qualify.mjs` with the pinned toolchain. Library code must stay `no_std`, allocation-free and free of `unsafe` and panic paths, and every fix needs a regression test that fails without it.

Formatting is not enforced with rustfmt: the sources keep a compact hand layout, and exported files must stay byte-identical (apart from crate renaming) to the development tree.
