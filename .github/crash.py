"""Prints the stack of the thread that crashed, from a crash report of macOS."""

import json
import sys

with open(sys.argv[1]) as file:
    file.readline()
    report = json.load(file)
print(sys.argv[1])
for key in ("exception", "termination", "vmRegionInfo"):
    print(f"{key}: {report.get(key)}")
images = report["usedImages"]
for thread in report["threads"]:
    if not thread.get("triggered"):
        continue
    print("thread:", thread.get("name"))
    state = thread.get("threadState", {})
    registers = [("x%d" % i, x) for i, x in enumerate(state.get("x", []))]
    registers += [(name, state[name]) for name in ("fp", "lr", "sp", "pc", "far", "esr") if name in state]
    print(" ".join("%s=%#x" % (name, x["value"]) for name, x in registers))
    frames = thread["frames"]
    for frame in frames[:60]:
        image = images[frame["imageIndex"]]
        place = "%#x" % (image.get("base", 0) + frame["imageOffset"])
        print(" ", place, image.get("name"), frame.get("symbol"), frame.get("symbolLocation"))
    print("frames:", len(frames))
