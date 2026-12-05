from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ExpirationConnections:
    by_outbound: dict[str, set[str]]
    by_auth: dict[str, set[str]]

    @classmethod
    def from_rows(cls, rows: list[Any], outbound_prefix: str) -> ExpirationConnections:
        by_outbound: dict[str, set[str]] = defaultdict(set)
        by_auth: dict[str, set[str]] = defaultdict(set)
        auth_fields = ("inboundUser", "inbound_user", "authUser", "auth_user", "user")
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]:
                continue
            connection_id = row["id"]
            chains = row.get("chains")
            if isinstance(chains, list):
                for tag in chains:
                    if isinstance(tag, str) and tag.startswith(outbound_prefix):
                        by_outbound[tag].add(connection_id)
            metadata = row.get("metadata")
            for source in (row, metadata):
                if not isinstance(source, dict):
                    continue
                for field in auth_fields:
                    value = source.get(field)
                    if isinstance(value, str) and value:
                        by_auth[value].add(connection_id)
        return cls(by_outbound, by_auth)

    def matching(self, outbound_tags: set[str], auth_names: set[str]) -> set[str]:
        result: set[str] = set()
        for tag in outbound_tags:
            result.update(self.by_outbound.get(tag, ()))
        for name in auth_names:
            result.update(self.by_auth.get(name, ()))
        return result
