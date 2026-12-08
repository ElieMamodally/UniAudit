"""Analyse HTML minimale (bibliothèque standard) : formulaires et balises meta."""
from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin


@dataclass
class Form:
    action: str
    method: str
    fields: dict[str, dict[str, str]] = field(default_factory=dict)

    def password_field(self) -> str | None:
        return next((n for n, a in self.fields.items() if a.get("type", "").lower() == "password"), None)

    def hidden_fields(self) -> dict[str, str]:
        return {n: a.get("value", "") for n, a in self.fields.items() if a.get("type", "").lower() == "hidden"}


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[Form] = []
        self.metas: list[dict[str, str]] = []
        self._current: Form | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current = Form(a.get("action", ""), (a.get("method") or "get").lower())
            self.forms.append(self._current)
        elif tag in ("input", "select", "textarea") and self._current is not None and a.get("name"):
            a.setdefault("type", "text" if tag == "input" else tag)
            self._current.fields[a["name"]] = a
        elif tag == "meta":
            self.metas.append(a)

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None


def parse(html: str) -> _Parser:
    p = _Parser()
    try:
        p.feed(html or "")
    except Exception:  # noqa: BLE001,S110 - HTML malformé : on garde ce qui a été lu
        pass
    return p


def login_form(html: str, page_url: str) -> Form | None:
    for f in parse(html).forms:
        if f.password_field():
            f.action = urljoin(page_url, f.action or page_url)
            return f
    return None


def meta_generator(html: str) -> str | None:
    for m in parse(html).metas:
        if m.get("name", "").lower() == "generator":
            return m.get("content")
    return None
