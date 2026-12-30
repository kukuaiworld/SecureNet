"""Bounded, offline-trained lexical HTTP detector. No request logging."""
import html
import json
import math
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote


def normalize(text):
    for _ in range(2):
        text = html.unescape(unquote(text))
    return unicodedata.normalize("NFKC", text).casefold().strip()


def parts(target, form=""):
    path, _, query = target.partition("?")
    fields = [normalize(re.sub(r"^https?://[^/]*", "", path, flags=re.I))]
    # Skip MIME boundaries and metadata. Inspect text parts without treating
    # quotes in Content-Disposition as attacks. Binary uploads are out of scope.
    if form.startswith("--") and "\n" in form:
        body = form.replace("\r\n", "\n")
        boundary = body.split("\n",1)[0]
        if 3 <= len(boundary) <= 72 and boundary+"--" in body:
            for section in body.split(boundary)[1:]:
                headers, sep, value = section.partition("\n\n")
                if sep and "filename=" not in headers.lower():
                    fields.append(normalize(value))
            form = ""
    # Decode JSON structure before scoring to avoid treating ordinary JSON syntax as evidence.
    if form.lstrip().startswith(("{", "[")):
        try:
            pending = [json.loads(form)]
        except (ValueError, RecursionError):
            pending = []
        if pending:
            form = ""
            while pending:
                item = pending.pop()
                if isinstance(item, dict):
                    pending.extend(item.values())
                    pending.extend(k for k in item if not re.fullmatch(r"[A-Za-z0-9_-]+", k))
                elif isinstance(item, list):
                    pending.extend(item)
                elif isinstance(item, str):
                    fields.append(normalize(item))
    for data in (query, form):
        for item in data.split("&"):
            if not item:
                continue
            key, sep, value = item.partition("=")
            if sep and not re.fullmatch(r"[\w.\[\]-]{1,80}", key):
                fields.append(normalize(key))
            fields.append(normalize((value if sep else key).replace("+", " ")))
    return tuple(fields)


# Count lexical families instead of identifiers, endpoint names or dataset IDs.
PATTERNS = tuple(map(re.compile, (
    r"\b(select|union|insert|update|delete|drop|from|where|having|sleep|benchmark|concat|char|cast|convert|order|limit|exec|information_schema|count|group|table|database)\b",
    r"\b(and|or|like|xor|as|by)\b", r"--|/\*|\*/|#",
    r"<[/!a-z]|javascript:|\bon\w{2,24}\s{0,10}=|\b(script|alert|document|iframe|svg|eval|window|prompt)\b",
    r"\.\.[/\\]|/etc/|/proc/|windows/|file:|php:",
    r"https?://|localhost|127\.0\.", r"\{\{|\$\{|<%|%>",
    r"[;|`]|\b(cat|wget|curl|bash|cmd|ping|whoami|powershell)\b",
    r"['\x22]", r"[()]", r"[=<>]", r"[^\w\s.-]", r"\s", r"[\x00-\x1f]",
    r"[^\x00-\x7f]", r"\d+", r"[^\w\s]{2,}", r"[/\\]", r"[{}\[\]]",
    r"\b\d{1,12}\s{0,5}[=<>]\s{0,5}\d", r"\b\w{1,24}\(", r"%[a-f0-9]{2}",
    r"[+*]", r"\b[a-z]{2,}\b", r"\b\w{1,10}:",
)))


RESOURCE = re.compile(r"(?:^|/)(?:\.env|\.git|wp-admin|phpmyadmin|etc/passwd|proc/self|\.ssh|web\.config|\.htaccess)(?:/|$)")
CODE = re.compile(r"\b(?:sleep|benchmark|select|union|exec|eval|system|passwd|shell|whoami|load_file|cmd|powershell|document|innerhtml|onerror|onload)\b")
def vector(fields):
    rows = [[len(p.findall(s)) for p in PATTERNS] + [len(s),len(set(s))] for s in fields]
    return ([max(col) for col in zip(*rows)] + [sum(col) for col in zip(*rows)] +
            [len(fields),sum(bool(RESOURCE.search(s)) for s in fields),
             sum(bool(CODE.search(s)) for s in fields),sum(s.isdigit() for s in fields),
             sum(not s for s in fields),sum(s.count("/") for s in fields)])


@lru_cache(maxsize=2)
def bundle(name):
    return json.loads(Path(__file__).with_name(name + ".json").read_text(encoding="utf8"))


def probability(model, values):
    margin = 0.0
    for tree in model["trees"]:
        node = tree
        while isinstance(node, list):
            index, threshold, left, right = node
            node = left if values[index] < threshold else right
        margin += node
    return 1 / (1 + math.exp(-max(-60, min(60, margin))))


EVIDENCE = (0,2,3,4,5,6,7,8,9,10,13,16,19,20,21,55,56)


def classify(fields):
    model = bundle("request9")
    features = vector(fields)
    confidence = probability(model, features)
    # Simple paths, product names and ordinary text alone are insufficient evidence.
    evidence = any(features[i] for i in EVIDENCE)
    alert = evidence and confidence >= model["cut"]
    if not evidence:
        confidence = 0.0
    return dict(model="request9", score=round(confidence,6), alert=alert)

FLOW_FIELDS = ('duration_us','forward_packets','backward_packets','forward_bytes','backward_bytes',
               'forward_max','backward_max','iat_mean','iat_std','iat_max','iat_min','fin','syn','rst','psh')


def flow_inputs(rows):
    import numpy as np
    x = np.asarray(rows, dtype=np.float64)
    if x.ndim != 2 or x.shape[1]!=15 or not np.isfinite(x).all() or x.min()<0 or x.max()>=1e20:
        raise ValueError("Invalid flow measurements")
    if not np.isin(x[:,11:], (0,1)).all():
        raise ValueError("Expected binary flags")
    # Sum integer log units. Floating point cancellation in long prefix sums
    # otherwise changes tiny variances and can flip a tree decision at replay.
    f=np.log1p(x.astype('f').astype(np.float64))
    units=np.rint(f*1000)
    items=[f]
    for w in (12,96):
        def avg(a):
            sums=np.vstack([np.zeros(a.shape[1]),np.cumsum(a,axis=0)])
            stop=np.arange(1,len(a)+1)
            start=np.maximum(0,stop-w)
            return (sums[stop]-sums[start])/(stop-start)[:,None]
        means=avg(units)
        items.extend([means/1000,np.sqrt(np.maximum(0,avg(units*units)-means*means))/1000,avg(x==0)])
    return np.column_stack(items).astype('f')


CIC_EXTRA = ('dst_port','protocol','fwd_min','fwd_mean','fwd_std','bwd_min','bwd_mean','bwd_std',
             'fwd_iat_total','fwd_iat_mean','fwd_iat_std','fwd_iat_max','fwd_iat_min',
             'bwd_iat_total','bwd_iat_mean','bwd_iat_std','bwd_iat_max','bwd_iat_min',
             'fwd_header','bwd_header','length_min','length_max','length_mean','length_std',
             'ack','urg','ece','init_fwd_win','init_bwd_win','active_forward','segment_min',
             'active_mean','idle_mean')


def extended(extra):
    import numpy as np
    x=np.asarray(extra,dtype=np.float64)
    if x.shape[-1]!=len(CIC_EXTRA) or not np.isfinite(x).all() or x.min() < -1 or x.max()>=1e20:
        raise ValueError('Invalid CIC measurements')
    x=x.astype('f').astype(np.float64)
    return (np.sign(x)*np.log1p(abs(x))).astype('f')


def flow_score(rows, extra):
    if len(rows)!=96:
        raise ValueError('Expected 96 consecutive flow measurements')
    model=bundle('infiltration9')
    confidence=probability(model,[*flow_inputs(rows)[-1],*extended(extra)])
    return dict(model='infiltration9',score=round(confidence,6),alert=confidence>=model['cut'])
