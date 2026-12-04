"""Version comparison for every version scheme the correlator meets.

Each scheme returns -1/0/1 like the classic ``cmp``.  Comparisons are pure and
deterministic (R-CORR-6).  ``generic`` is used for upstream/source-build
versions and is deliberately conservative: it reports *low confidence* when it
meets a shape it cannot order reliably, so the correlator can grade the verdict
``possibly-affected`` instead of guessing.
"""
from __future__ import annotations

import re
from typing import Callable, Optional, Tuple

# --------------------------------------------------------------------------- dpkg


def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) else 0
            bc = _dpkg_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _dpkg_split(v: str) -> Tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        up, rev = v.rsplit("-", 1)
    else:
        up, rev = v, ""
    return epoch, up, rev


def dpkg_cmp(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _dpkg_verrevcmp(ua, ub)
    if c:
        return c
    return _dpkg_verrevcmp(ra, rb)


# --------------------------------------------------------------------------- rpm

_RPM_SEG = re.compile(r"(\d+|[a-zA-Z]+|[~^])")


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    while True:
        while i < len(a) and not (a[i].isalnum() or a[i] in "~^"):
            i += 1
        while j < len(b) and not (b[j].isalnum() or b[j] in "~^"):
            j += 1
        # tilde sorts before everything
        if (i < len(a) and a[i] == "~") or (j < len(b) and b[j] == "~"):
            if not (i < len(a) and a[i] == "~"):
                return 1
            if not (j < len(b) and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue
        # caret sorts after end-of-string but before anything else
        if (i < len(a) and a[i] == "^") or (j < len(b) and b[j] == "^"):
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if i >= len(a) or j >= len(b):
            break
        if a[i].isdigit():
            m = re.match(r"\d+", a[i:]).group()
            nm = re.match(r"\d+", b[j:])
            if not nm:
                return 1  # numeric beats alpha
            n = nm.group()
            isnum = True
        else:
            m = re.match(r"[a-zA-Z]+", a[i:]).group()
            nm = re.match(r"[a-zA-Z]+", b[j:])
            if not nm:
                return -1
            n = nm.group()
            isnum = False
        i += len(m)
        j += len(n)
        if isnum:
            mi, ni = int(m), int(n)
            if mi != ni:
                return -1 if mi < ni else 1
        elif m != n:
            return -1 if m < n else 1
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def _rpm_split(v: str) -> Tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        ver, rel = v.rsplit("-", 1)
    else:
        ver, rel = v, ""
    return epoch, ver, rel


def rpm_cmp(a: str, b: str) -> int:
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _rpmvercmp(va, vb)
    if c:
        return c
    if not ra or not rb:  # a missing release matches any release
        return 0
    return _rpmvercmp(ra, rb)


# --------------------------------------------------------------------------- apk

_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
_APK_RE = re.compile(r"^(?P<nums>\d+(?:\.\d+)*)(?P<letter>[a-z]?)(?P<suf>(?:_[a-z]+\d*)*)(?:-r(?P<rel>\d+))?$")


def _apk_key(v: str):
    m = _APK_RE.match(v.strip())
    if not m:
        return None
    nums = [int(x) for x in m.group("nums").split(".")]
    letter = m.group("letter") or ""
    sufs = []
    for s in filter(None, m.group("suf").split("_")):
        sm = re.match(r"([a-z]+)(\d*)", s)
        sufs.append((_APK_SUFFIX.get(sm.group(1), 0), int(sm.group(2) or 0)))
    return nums, letter, sufs, int(m.group("rel") or 0)


def apk_cmp(a: str, b: str) -> int:
    ka, kb = _apk_key(a), _apk_key(b)
    if ka is None or kb is None:
        return generic_cmp(a, b)
    na, nb = ka[0], kb[0]
    for x, y in zip(na, nb):
        if x != y:
            return -1 if x < y else 1
    if len(na) != len(nb):
        return -1 if len(na) < len(nb) else 1
    if ka[1] != kb[1]:
        return -1 if ka[1] < kb[1] else 1
    sa, sb = ka[2], kb[2]
    for x, y in zip(sa, sb):
        if x != y:
            return -1 if x < y else 1
    if len(sa) != len(sb):
        # an extra pre-release suffix sorts lower, an extra post-release higher
        extra = (sa if len(sa) > len(sb) else sb)[min(len(sa), len(sb))]
        sign = 1 if extra[0] > 0 else -1
        return sign if len(sa) > len(sb) else -sign
    return (ka[3] > kb[3]) - (ka[3] < kb[3])


# --------------------------------------------------------------------------- generic / upstream

_PRE = {"dev": -5, "alpha": -4, "a": -4, "beta": -3, "b": -3, "pre": -2, "preview": -2, "rc": -1, "cr": -1}
_TOKEN = re.compile(r"\d+|[a-zA-Z]+")


def _tokens(v: str):
    v = v.strip().lower()
    v = re.sub(r"^v(?=\d)", "", v)
    # drop build metadata (semver '+...')
    v = v.split("+", 1)[0]
    return _TOKEN.findall(v)


def generic_cmp_conf(a: str, b: str) -> Tuple[int, bool]:
    """Compare upstream versions; return (cmp, confident).

    Rules: numeric tokens compare numerically.  An alphabetic token that is a
    known pre-release word (alpha/beta/rc/...) sorts *below* the absence of a
    token (1.0rc1 < 1.0); any other alphabetic token sorts *above* it
    (OpenSSL 1.1.1w > 1.1.1, OpenSSH 9.2p1 > 9.2).  Mixing a number against a
    word at the same position is reported as low confidence.
    """
    ta, tb = _tokens(a), _tokens(b)
    confident = bool(ta) and bool(tb)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x == y:
            continue
        if x is None or y is None:
            tok = x if x is not None else y
            sign = 1 if x is not None else -1  # sign when ``a`` has the extra token
            if tok.isdigit():
                if int(tok) == 0:
                    continue  # 1.0 == 1.0.0
                return sign, confident
            if tok in _PRE:
                return -sign, confident
            return sign, confident
        if x.isdigit() and y.isdigit():
            xi, yi = int(x), int(y)
            if xi != yi:
                return (-1 if xi < yi else 1), confident
            continue
        if x.isdigit() != y.isdigit():
            # e.g. "1.0.rc1" vs "1.0.1": pre-release word < number; other words: unsure
            word = y if x.isdigit() else x
            if word in _PRE:
                return (1 if x.isdigit() else -1), confident
            return (1 if x.isdigit() else -1), False
        px, py = _PRE.get(x), _PRE.get(y)
        if px is not None and py is not None:
            if px != py:
                return (-1 if px < py else 1), confident
            continue
        if px is not None or py is not None:
            return (-1 if px is not None else 1), confident
        return (-1 if x < y else 1), confident
    return 0, confident


def generic_cmp(a: str, b: str) -> int:
    return generic_cmp_conf(a, b)[0]


# --------------------------------------------------------------------------- PEP 440 (approximate) and semver

def semver_cmp(a: str, b: str) -> int:
    return generic_cmp(a, b)


SCHEMES: dict[str, Callable[[str, str], int]] = {
    "dpkg": dpkg_cmp,
    "rpm": rpm_cmp,
    "apk": apk_cmp,
    "generic": generic_cmp,
    "semver": semver_cmp,
    "pep440": generic_cmp,
}


def compare(scheme: str, a: str, b: str) -> Tuple[int, bool]:
    """Compare two versions under ``scheme``; returns (cmp, confident)."""
    if scheme in ("generic", "semver", "pep440"):
        return generic_cmp_conf(a, b)
    fn = SCHEMES.get(scheme)
    if fn is None:
        return generic_cmp_conf(a, b)
    return fn(a, b), True


def in_range(scheme: str, version: str, introduced: Optional[str] = None, fixed: Optional[str] = None,
             last_affected: Optional[str] = None, introduced_exclusive: bool = False) -> Tuple[bool, bool]:
    """Is ``version`` inside [introduced, fixed) / [introduced, last_affected]?

    Returns (inside, confident).  ``introduced`` of ``None`` or ``"0"`` means
    "since the beginning".
    """
    confident = True
    if introduced not in (None, "", "0", "*"):
        c, ok = compare(scheme, version, introduced)
        confident &= ok
        if c < 0 or (introduced_exclusive and c == 0):
            return False, confident
    if fixed not in (None, "", "*"):
        c, ok = compare(scheme, version, fixed)
        confident &= ok
        if c >= 0:
            return False, confident
    if last_affected not in (None, "", "*"):
        c, ok = compare(scheme, version, last_affected)
        confident &= ok
        if c > 0:
            return False, confident
    return True, confident
