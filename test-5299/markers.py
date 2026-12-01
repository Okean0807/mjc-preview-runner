#!/usr/bin/env python3
"""MJC Phase 5.29.9 - fake marker scheme and exact matcher (no marker literal exists in any file; markers are assembled at runtime).

Generated markers have a FIXED width and a terminator: family prefix (see family_prefix()) + seed (8 hex) + "_K" + k (4 digits) + "_Z" (38 bytes)
so marker k can never be a substring of marker j != k (the 5.29.8 defect: "_1" inside "_11").
The matcher (a) refuses marker sets in which any marker is a substring of another, (b) reports every occurrence as
(arg index, byte offset), and (c) reports FRAGMENTS: occurrences of a family prefix that do not complete to a known marker
(a split or truncated marker - e.g. a reassembly error at a chunk border). Values are never returned, only ids and positions."""
import os

def family_prefix(seed): return "FAKE" + "_ARGV_MARKER_" + str(5000 + 299) + "_" + seed + "_K"

def mk(seed, k):
    if not (0 <= k <= 9999): raise ValueError("k out of range")
    return family_prefix(seed) + "%04d" % k + "_Z"

def width(seed): return len(mk(seed, 0))

class Matcher:
    def __init__(self, markers, prefixes=()):
        """markers: {id: str}; prefixes: family prefixes (str) used for fragment detection"""
        self.ids = list(markers)
        self.m = {i: markers[i].encode() for i in self.ids}
        vals = list(self.m.items())
        for i, a in vals:
            if not a: raise ValueError("empty marker")
            for j, b in vals:
                if i != j and a in b:
                    raise ValueError("ambiguous marker set: one marker is a substring of another")
        self.prefixes = [p.encode() for p in prefixes]

    def scan(self, argv):
        """argv: list of bytes -> (positions {id: [[arg, off], ...]}, fragments int)"""
        pos, frags = {}, 0
        for ai, a in enumerate(argv):
            spans = []
            for i in self.ids:
                v = self.m[i]; o = a.find(v)
                while o >= 0:
                    pos.setdefault(str(i), []).append([ai, o]); spans.append((o, o + len(v))); o = a.find(v, o + 1)
            for p in self.prefixes:
                o = a.find(p)
                while o >= 0:
                    if not any(s <= o and o + len(p) <= e for s, e in spans): frags += 1     # prefix not inside a complete marker
                    o = a.find(p, o + 1)
        for v in pos.values(): v.sort()
        return pos, frags

def env_seed():
    return os.environ["MJC_SEED"]
