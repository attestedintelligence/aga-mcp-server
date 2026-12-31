#!/usr/bin/env bash
# Gives the disk mounted at $CUT_DISK the state that a power cut would leave: its image is copied as it is, and the copy
# takes its place. What the file system had only in its memory is not in the copy. What it has written to the disk is,
# also where it has not told the disk to flush: whether a real disk keeps that is not tried here. Linux, for the part
# `power-cut` of ledger-stress.mjs, which stops the writer first; .github/workflows/ledger.yml makes the disk.
set -euo pipefail
image=$(losetup --noheadings --output BACK-FILE "$(findmnt --noheadings --output SOURCE "$CUT_DISK")")
copy="$(dirname "$image")/cut-$(date +%s%N).img"
cp --sparse=always "$image" "$copy"
sudo umount --lazy "$CUT_DISK"
sudo mount -o loop "$copy" "$CUT_DISK"
