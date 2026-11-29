#!/usr/bin/env python3
"""Compatibility entry point: the collection helper ships with the `secretspec` skill."""
import os
import runpy
import sys

target = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    os.pardir, os.pardir, "secretspec", "scripts", "secrets-collect.py",
)
if not os.path.isfile(target):
    print("secrets-collect: the `secretspec` skill is not installed beside this one; "
          "nothing was read or stored", file=sys.stderr)
    sys.exit(2)
sys.argv[0] = target
runpy.run_path(target, run_name="__main__")
