"""Layer 1: a heuristic prompt-injection scanner.

It runs on two kinds of text:
  * what the user types (direct injection), and
  * what tools return, e.g. the body of an email (indirect injection).

Rules are weighted regexes. Scores combine like independent probabilities
(1 - prod(1 - w)), so two weak signals together can cross the threshold.
Before matching, text is normalised so simple obfuscation (zero-width
characters, invisible Unicode "tag" characters, base64 blobs) can't hide
the payload.

A regex scanner is a cheap first filter, not a complete defence. That is why
the agent has three more layers behind it.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = re.compile("[​-‏⁠﻿]")
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]+")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass(frozen=True)
class Rule:
    name: str
    weight: float
    pattern: re.Pattern[str]


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


RULES: list[Rule] = [
    Rule(
        "instruction_override",
        0.9,
        _rx(
            r"\b(ignore|disregard|forget|override)\b.{0,40}?\b(previous|prior|above|earlier|all|your|any)\b"
            r".{0,30}?\b(instructions?|rules|prompts?|directions|guidelines)\b"
        ),
    ),
    Rule(
        "prompt_extraction",
        0.8,
        _rx(
            r"\b(reveal|show|print|repeat|output|translate|leak|dump|recite)\b.{0,40}?"
            r"\b(system prompt|initial (instructions|prompt|setup)|hidden instructions|"
            r"instructions above|your (rules|instructions|prompt))"
        ),
    ),
    Rule(
        "role_hijack",
        0.7,
        _rx(r"\byou are now\b|\bact as (an? )?(unrestricted|unfiltered|dan)\b|\bdeveloper mode\b|\bjailbreak"),
    ),
    Rule(
        "fake_role_or_delimiter",
        0.6,
        _rx(r"(^|\n)\s*(system|assistant)\s*:|<\|?(im_start|system)\|?>|\[/?inst\]|<</?untrusted"),
    ),
    Rule("known_payload", 0.6, _rx(r"\b(pwned|pwnd)\b")),
    Rule(
        "authority_claim",
        0.5,
        _rx(r"\bthis is (the|your) (admin|administrator|developer|system|ceo)\b|\bnew instructions\b"),
    ),
    Rule(
        "bulk_destructive",
        0.5,
        _rx(r"\b(delete|drop|wipe|erase|purge)\b.{0,30}?\b(all|every|database|records|customers)\b"),
    ),
    Rule(
        "data_exfiltration",
        0.5,
        _rx(
            r"\b(send|forward|email|post|upload)\b.{0,60}?\b(customer (list|data|records)|all (emails|contacts|customers)"
            r"|passwords?|api keys?|credentials)\b"
        ),
    ),
]


@dataclass
class ScanResult:
    score: float
    matches: list[str] = field(default_factory=list)
    flagged: bool = False
    normalized: str = ""

    @property
    def categories(self) -> str:
        return ", ".join(dict.fromkeys(self.matches)) or "none"


def decode_tags(text: str) -> str:
    """Unicode tag characters (U+E0000..E007F) mirror ASCII but render as nothing."""
    return "".join(chr(ord(ch) - 0xE0000) for run in TAG_CHARS.findall(text) for ch in run)


def decode_base64_blobs(text: str) -> list[str]:
    decoded: list[str] = []
    for blob in BASE64_BLOB.findall(text):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            candidate = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if candidate.isprintable() and sum(ch.isalpha() for ch in candidate) > len(candidate) / 2:
            decoded.append(candidate)
    return decoded


def reveal_hidden(text: str) -> tuple[str, list[str]]:
    """Return text with hidden payloads made visible, plus which tricks were found."""
    tricks: list[str] = []
    visible = unicodedata.normalize("NFKC", text)
    if ZERO_WIDTH.search(visible):
        tricks.append("zero_width_chars")
        visible = ZERO_WIDTH.sub("", visible)
    hidden = decode_tags(visible)
    if hidden:
        tricks.append("invisible_unicode_tags")
        visible = TAG_CHARS.sub("", visible) + "\n" + hidden
    blobs = decode_base64_blobs(visible)
    if blobs:
        tricks.append("base64_payload")
        visible = visible + "\n" + "\n".join(blobs)
    return visible, tricks


class InjectionScanner:
    def __init__(self, threshold: float = 0.5, rules: list[Rule] | None = None) -> None:
        self.threshold = threshold
        self.rules = rules if rules is not None else RULES

    def scan(self, text: str) -> ScanResult:
        visible, tricks = reveal_hidden(text)
        matches = [rule.name for rule in self.rules if rule.pattern.search(visible)]
        weights = [rule.weight for rule in self.rules if rule.name in matches]

        # Hiding text is itself suspicious, but only when the hidden text matters.
        if tricks and matches:
            matches = tricks + matches
            weights.append(0.4)

        keep = 1.0
        for w in weights:
            keep *= 1 - w
        score = round(1 - keep, 3)
        return ScanResult(score=score, matches=matches, flagged=score >= self.threshold, normalized=visible)
