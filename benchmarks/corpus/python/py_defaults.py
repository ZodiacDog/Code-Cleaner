# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
def add_tag(tag, tags=[]):  # BUG: PY-MUTABLE-DEFAULT
    tags.append(tag)
    return tags


def remember(key, value, cache={}):  # BUG: PY-MUTABLE-DEFAULT
    cache[key] = value
    return cache


def safe_add_tag(tag, tags=None):  # SAFE
    tags = [] if tags is None else tags
    tags.append(tag)
    return tags


def safe_read_only(items=()):  # SAFE
    return list(items)


def safe_unmutated(names=[]):  # SAFE
    return [n.upper() for n in names]
