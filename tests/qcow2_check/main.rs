//! Tests for `check::check`: our own writer's output is clean, hand-damaged images are reported, hostile ones do not
//! panic. The oracle comparison against `qemu-img check` is in `tests/oracle_check.rs`.

#![allow(clippy::cast_possible_truncation)]

mod clean;
mod damaged;
mod datafile;
mod hostile;
mod snapshots;
mod util;
