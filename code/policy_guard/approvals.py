"""Time-bounded, scope-bound approval store with canonical SHA-256 fingerprinting and replay protection."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Callable, Protocol


@dataclass(frozen=True)
class ApprovalLease:
    fingerprint: str
    action_summary: str
    workspace: str
    session_id: str
    granted_at: float
    expires_at: float
    uses_remaining: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "action_summary": self.action_summary,
            "workspace": self.workspace,
            "session_id": self.session_id,
            "granted_at": self.granted_at,
            "expires_at": self.expires_at,
            "uses_remaining": self.uses_remaining,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApprovalLease | None:
        try:
            fp = str(data["fingerprint"])
            summary = str(data["action_summary"])
            workspace = str(data["workspace"])
            session_id = str(data["session_id"])
            granted_at = float(data["granted_at"])
            expires_at = float(data["expires_at"])
            uses_raw = data.get("uses_remaining")
            uses = None if uses_raw is None else int(uses_raw)
        except (KeyError, TypeError, ValueError):
            return None
        return cls(
            fingerprint=fp,
            action_summary=summary,
            workspace=workspace,
            session_id=session_id,
            granted_at=granted_at,
            expires_at=expires_at,
            uses_remaining=uses,
        )


def compute_fingerprint(
    kind: str,
    canonical_payload: Any,
    workspace: str | Path,
    session_id: str = "default",
) -> str:
    workspace_norm = os.path.realpath(str(workspace))
    envelope = {
        "v": 1,
        "kind": kind,
        "workspace": workspace_norm,
        "session_id": session_id,
        "payload": canonical_payload,
    }
    encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ApprovalStore(Protocol):
    def grant(
        self,
        fingerprint: str,
        action_summary: str,
        workspace: str | Path,
        session_id: str = "default",
        ttl_seconds: float = 600.0,
        uses_remaining: int | None = None,
    ) -> ApprovalLease: ...

    def check(self, fingerprint: str, workspace: str | Path, session_id: str = "default", consume: bool = True) -> ApprovalLease | None: ...

    def revoke(self, fingerprint: str) -> bool: ...

    def list_active(self) -> list[ApprovalLease]: ...


class InMemoryApprovalStore:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._leases: dict[str, ApprovalLease] = {}

    def _prune(self) -> None:
        now = self._clock()
        expired = [
            fp for fp, lease in self._leases.items()
            if lease.expires_at <= now or (lease.uses_remaining is not None and lease.uses_remaining <= 0)
        ]
        for fp in expired:
            del self._leases[fp]

    def grant(
        self,
        fingerprint: str,
        action_summary: str,
        workspace: str | Path,
        session_id: str = "default",
        ttl_seconds: float = 600.0,
        uses_remaining: int | None = None,
    ) -> ApprovalLease:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = self._clock()
        lease = ApprovalLease(
            fingerprint=fingerprint,
            action_summary=action_summary,
            workspace=os.path.realpath(str(workspace)),
            session_id=session_id,
            granted_at=now,
            expires_at=now + ttl_seconds,
            uses_remaining=uses_remaining,
        )
        self._prune()
        self._leases[fingerprint] = lease
        return lease

    def check(self, fingerprint: str, workspace: str | Path, session_id: str = "default", consume: bool = True) -> ApprovalLease | None:
        self._prune()
        lease = self._leases.get(fingerprint)
        if lease is None:
            return None
        workspace_real = os.path.realpath(str(workspace))
        if lease.workspace != workspace_real or lease.session_id != session_id:
            return None
        if consume and lease.uses_remaining is not None:
            remaining = lease.uses_remaining - 1
            if remaining <= 0:
                del self._leases[fingerprint]
            else:
                self._leases[fingerprint] = ApprovalLease(
                    fingerprint=lease.fingerprint,
                    action_summary=lease.action_summary,
                    workspace=lease.workspace,
                    session_id=lease.session_id,
                    granted_at=lease.granted_at,
                    expires_at=lease.expires_at,
                    uses_remaining=remaining,
                )
        return lease

    def revoke(self, fingerprint: str) -> bool:
        return self._leases.pop(fingerprint, None) is not None

    def list_active(self) -> list[ApprovalLease]:
        self._prune()
        return list(self._leases.values())


class JsonFileApprovalStore:
    def __init__(self, file_path: Path, clock: Callable[[], float] = time.time) -> None:
        self._path = Path(file_path)
        self._clock = clock

    def _load(self) -> dict[str, ApprovalLease]:
        now = self._clock()
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        active: dict[str, ApprovalLease] = {}
        for key, item in raw.items():
            if not isinstance(item, dict):
                continue
            lease = ApprovalLease.from_dict(item)
            if lease is None or lease.fingerprint != key:
                continue
            if lease.expires_at <= now:
                continue
            if lease.uses_remaining is not None and lease.uses_remaining <= 0:
                continue
            active[key] = lease
        return active

    def _save(self, leases: dict[str, ApprovalLease]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        serialized = {fp: lease.to_dict() for fp, lease in leases.items()}
        tmp_path = self._path.with_name(f"{self._path.name}.{os.getpid()}.tmp")
        tmp_path.write_text(json.dumps(serialized, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp_path, self._path)

    def grant(
        self,
        fingerprint: str,
        action_summary: str,
        workspace: str | Path,
        session_id: str = "default",
        ttl_seconds: float = 600.0,
        uses_remaining: int | None = None,
    ) -> ApprovalLease:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = self._clock()
        lease = ApprovalLease(
            fingerprint=fingerprint,
            action_summary=action_summary,
            workspace=os.path.realpath(str(workspace)),
            session_id=session_id,
            granted_at=now,
            expires_at=now + ttl_seconds,
            uses_remaining=uses_remaining,
        )
        leases = self._load()
        leases[fingerprint] = lease
        self._save(leases)
        return lease

    def check(self, fingerprint: str, workspace: str | Path, session_id: str = "default", consume: bool = True) -> ApprovalLease | None:
        leases = self._load()
        lease = leases.get(fingerprint)
        if lease is None:
            return None
        workspace_real = os.path.realpath(str(workspace))
        if lease.workspace != workspace_real or lease.session_id != session_id:
            return None
        if consume and lease.uses_remaining is not None:
            remaining = lease.uses_remaining - 1
            if remaining <= 0:
                del leases[fingerprint]
            else:
                leases[fingerprint] = ApprovalLease(
                    fingerprint=lease.fingerprint,
                    action_summary=lease.action_summary,
                    workspace=lease.workspace,
                    session_id=lease.session_id,
                    granted_at=lease.granted_at,
                    expires_at=lease.expires_at,
                    uses_remaining=remaining,
                )
            self._save(leases)
        return lease

    def revoke(self, fingerprint: str) -> bool:
        leases = self._load()
        if fingerprint not in leases:
            return False
        del leases[fingerprint]
        self._save(leases)
        return True

    def list_active(self) -> list[ApprovalLease]:
        return list(self._load().values())
