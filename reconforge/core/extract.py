"""Extractor shim: existing module output dicts -> typed ReconEvents.

Modules keep their (data, findings) contract untouched; this walks the
known field shapes and emits events. Unknown shapes yield nothing —
the shim never guesses.
"""

from __future__ import annotations

from typing import Any

from reconforge.core.eventmodel import (
    DNS_NAME,
    EMAIL_ADDRESS,
    IP_ADDRESS,
    OPEN_TCP_PORT,
    PHONE_NUMBER,
    TARGET,
    URL,
    USERNAME,
    ReconEvent,
)

_HOST_KEYS = {"subdomains", "hosts", "hostnames", "resolved", "sans",
              "certificate_names", "names", "subject_alt_names",
              "hostname", "aliases", "host", "domain"}
_IP_KEYS = {"ips", "ip_addresses", "addresses", "a", "ip"}
_EMAIL_KEYS = {"emails", "emails_found"}
_URL_KEYS = {"urls", "live", "links", "live_urls", "web_urls",
             "interesting_urls"}
_PHONE_KEYS = {"phones", "phone_numbers"}


def target_event_id(target_value: str, module_id: str) -> str:
    return ReconEvent.make(TARGET, target_value, module_id).id


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if isinstance(v, (str, int))]
    return []


def extract_events(module_id: str, target_value: str, data: Any) -> list[ReconEvent]:
    """Map one module's output data onto typed events (deduped, ordered)."""
    if not isinstance(data, (dict, list)):
        return []
    parent = target_event_id(target_value, module_id)
    out: list[ReconEvent] = []
    seen: set[str] = set()

    def add(event: ReconEvent) -> None:
        if event.id not in seen:
            seen.add(event.id)
            out.append(event)

    def walk(node: Any, key: str = "") -> None:
        if key.lower() in ("ports", "open_ports") and isinstance(node, (list, tuple, set)):
            nums = sorted({int(v) for v in node if str(v).isdigit()})
            for n in nums:
                add(ReconEvent.make(
                    OPEN_TCP_PORT, f"{target_value}:{n}", module_id,
                    parent_id=parent,
                    data_json={"host": target_value, "port": n}))
            return
        if isinstance(node, dict):
            low = key.lower()
            # Username/profile verdict entries: only found/possible count,
            # tagged with their platform; unknown/not_found never emit.
            if "platform" in node and "status" in node:
                if node.get("status") in ("likely_found", "possible") \
                        and isinstance(node.get("url"), str):
                    platform = str(node.get("platform", "")).strip().lower()
                    tags = (f"platform:{platform}",) if platform else ()
                    add(ReconEvent.make(URL, node["url"], module_id,
                                        parent_id=parent, tags=tags))
                return
            if low == "unknown":
                return
            if low in ("ports", "open_ports") and isinstance(node, (list, tuple)):
                nums = sorted({int(v) for v in node if str(v).isdigit()})
                for n in nums:
                    add(ReconEvent.make(
                        OPEN_TCP_PORT, f"{target_value}:{n}", module_id,
                        parent_id=parent,
                        data_json={"host": target_value, "port": n}))
                return
            if key == "username" and isinstance(node, str):
                add(ReconEvent.make(USERNAME, node, module_id, parent_id=parent))
                return
            for k, v in node.items():
                walk(v, str(k))
            return
        if isinstance(node, (list, tuple, set)):
            for item in node:
                walk(item, key)
            return
        text = str(node).strip()
        if not text:
            return
        low = key.lower()
        if low == "port" and text.isdigit():
            add(ReconEvent.make(OPEN_TCP_PORT, f"{target_value}:{text}",
                                module_id, parent_id=parent,
                                data_json={"host": target_value,
                                           "port": int(text)}))
        elif low == "value" and "@" in text:
            add(ReconEvent.make(EMAIL_ADDRESS, text, module_id, parent_id=parent))
        elif low in _HOST_KEYS:
            add(ReconEvent.make(DNS_NAME, text, module_id, parent_id=parent))
        elif low in _IP_KEYS:
            add(ReconEvent.make(IP_ADDRESS, text, module_id, parent_id=parent))
        elif low in _EMAIL_KEYS:
            add(ReconEvent.make(EMAIL_ADDRESS, text, module_id, parent_id=parent))
        elif low in _URL_KEYS or low in ("url", "profile_url"):
            if text.startswith(("http://", "https://")):
                add(ReconEvent.make(URL, text, module_id, parent_id=parent))
        elif low in _PHONE_KEYS:
            add(ReconEvent.make(PHONE_NUMBER, text, module_id, parent_id=parent))
        elif low == "username":
            add(ReconEvent.make(USERNAME, text, module_id, parent_id=parent))

    walk(data)
    return out
