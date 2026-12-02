"""Algorithm names Java reads from the project's own configuration at run time: `MessageDigest.getInstance(props.getProperty("digest"))`
with `digest=MD5` in a .properties file, or `@Value("${tokens.cipher}")` with Spring's application.yml.

Only files inside the scanned folder are read and only a key one of them sets is resolved: nothing is guessed, run or fetched.
A key set in several files gives each value, unless the code names the file it loads. The rebuilt call goes through the ordinary
Java rules, so this module holds no algorithm knowledge. Not followed: -D flags, environment variables, profiles, placeholders
inside values, YAML lists and flow style, and variables across files.
"""
import re
from collections import defaultdict

from ..model import Detection
from . import iter_files, rel, is_test, read
from .lexer import split, line_of
from .params import IDENT, resolve

API = r"\b((?:Cipher|MessageDigest|Mac|Signature|KeyPairGenerator|KeyGenerator|KeyAgreement|SecretKeyFactory|KeyFactory)\.getInstance)\(\s*"
GET = r'(?:[\w$]+(?:\(\))?\.)*getProperty\(\s*"([^"\n]+)"\s*(?:,\s*"[^"\n]*"\s*)?\)'
INLINE = re.compile(API + GET + r"\s*[,)]")
BY_NAME = re.compile(API + rf"({IDENT})\s*[,)]")
ASSIGN = re.compile(rf"\b({IDENT})\s*=\s*" + GET)
VALUE = re.compile(r'@Value\(\s*"\$\{([^}:"\n]+)(?::[^}"\n]*)?\}"\s*\)\s*(?:final\s+)?(?:(?:private|protected|public|static|final)\s+)*[\w$.<>]+\s+' + rf"({IDENT})")
NAMED = re.compile(r'"(?:[^"\n]*/)?([\w.-]+\.(?:properties|ya?ml))"')
SANE = re.compile(r"^[\w./+-]{1,80}$")
YAML_NAME = re.compile(r"^(?:application|bootstrap)[\w-]*\.ya?ml$", re.I)


def uses(code):
    """(position, API, key) for each crypto API given a property read directly or through a variable or @Value field of this file."""
    names = defaultdict(set)
    for m in ASSIGN.finditer(code):
        names[m.group(1)].add(m.group(2))
    for m in VALUE.finditer(code):
        names[m.group(2)].add(m.group(1))
    out = [(m.start(), m.group(1), m.group(2)) for m in INLINE.finditer(code)]
    out += [(m.start(), m.group(1), key) for m in BY_NAME.finditer(code) for key in sorted(names.get(m.group(2), ()))]
    return out


def properties(text):
    """(key, line, value) from a .properties file; continued lines are skipped."""
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#!" or s.endswith("\\"):
            continue
        m = re.match(r"((?:\\.|[^=:\s\\])+)\s*[=:\s]\s*(.*)$", s)
        if m:
            yield m.group(1).replace("\\", ""), n, m.group(2).strip()


def yaml(text):
    """(dotted key, line, scalar) from block-style YAML mappings; lists and flow style are skipped."""
    stack = []
    for n, raw in enumerate(text.splitlines(), 1):
        if raw.startswith(("---", "...")):
            stack = []
            continue
        s = raw.split(" #")[0].rstrip()
        if not s.strip() or s.lstrip().startswith(("#", "-")):
            continue
        m = re.match(r"^(\s*)([\w.-]+)\s*:(?:\s+(.*))?$", s)
        if not m:
            continue
        indent = len(m.group(1))
        stack = [(i, k) for i, k in stack if i < indent]
        value = (m.group(3) or "").strip()
        if value:
            yield ".".join([k for _, k in stack] + [m.group(2)]), n, value.strip("'\"")
        else:
            stack.append((indent, m.group(2)))


def settings(root, scope):
    keys = defaultdict(list)
    for p in iter_files(root, scope):
        kind = properties if p.suffix.lower() == ".properties" else yaml if YAML_NAME.match(p.name) else None
        text = read(p) if kind else None
        if text:
            path = rel(root, p)
            for key, line, value in kind(text):
                keys[key].append((path, line, value))
    return keys


def scan(root, scope=False):
    found = []
    for p in iter_files(root, scope):
        if p.suffix.lower() == ".java":
            text = read(p)
            if text and ("getProperty" in text or "@Value" in text):
                code = split(text, "java")[0]
                hits = uses(code)
                if hits:
                    found.append((rel(root, p), text, code, hits))
    if not found:
        return []
    keys = settings(root, scope)
    sink = []
    for path, text, code, hits in found:
        named = set(NAMED.findall(text))
        for pos, api, key in hits:
            defs = keys.get(key, [])
            defs = [d for d in defs if d[0].rsplit("/", 1)[-1] in named] or defs
            line = line_of(code, pos)
            snippet = text.splitlines()[line - 1].strip()[:160]
            for where, n, value in defs:
                if not SANE.match(value):
                    continue
                for algo, params in resolve("java", f'{api}("{value}")'):
                    sink.append(Detection(algo=algo, file=path, line=line, evidence="property", detector="properties", lang="java",
                                          snippet=f"{snippet}  [{key}={value}, {where}:{n}]",
                                          params={k: x for k, x in dict(params, literal=value, property=key, defined_at=f"{where}:{n}").items() if x},
                                          context={"test"} if is_test(path) else set(), reason=f"{key} is set to {value} in {where} line {n}"))
    return sink
