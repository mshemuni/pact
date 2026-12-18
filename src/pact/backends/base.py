"""The supplicant backend base class (todo.md 2.2).

A backend applies ``EapSettings`` from a connector to the system and reports
status. It knows nothing about how the settings were obtained.
"""

import enum
from abc import ABC, abstractmethod
from dataclasses import dataclass

from pact.connectors import EapSettings
from pact.i18n import N_


class TargetKind(enum.StrEnum):
    WIRED = "wired"
    WIFI = "wifi"


@dataclass(frozen=True)
class Target:
    """What a profile is for: a wired interface or a Wi-Fi network (todo.md 1.7)."""

    kind: TargetKind
    name: str  # the interface for wired, the SSID for Wi-Fi

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", TargetKind(self.kind))
        if not self.name or any(c in self.name for c in "\n\r\0"):
            raise ValueError("a target needs a name without line breaks")
        if self.kind is TargetKind.WIFI and len(self.name.encode()) > 32:
            raise ValueError("an SSID is at most 32 bytes")

    @classmethod
    def wired(cls, interface: str) -> "Target":
        return cls(TargetKind.WIRED, interface)

    @classmethod
    def wifi(cls, ssid: str) -> "Target":
        return cls(TargetKind.WIFI, ssid)

    def __str__(self) -> str:
        return f"{self.kind}:{self.name}"


class State(enum.StrEnum):
    """A target's state. Each value is an English text that clients translate (Q41)."""

    NOT_CONFIGURED = N_("not configured")  # pact has no profile for the target
    DISCONNECTED = N_("disconnected")  # the profile exists but isn't in use, e.g. cable out or Wi-Fi out of range
    CONNECTING = N_("connecting")
    CONNECTED = N_("connected")
    FAILED = N_("failed")  # 802.1X authentication failed or timed out


@dataclass(frozen=True)
class Status:
    state: State
    reason: str = ""


class Backend(ABC):
    """Base class of every supplicant backend."""

    @abstractmethod
    def apply(self, target: Target, settings: EapSettings) -> bool:
        """Create or update pact's profile for ``target``. Return whether anything changed.

        Running it again with the same settings changes nothing.
        """

    @abstractmethod
    def remove(self, target: Target) -> bool:
        """Delete pact's profile for ``target``, leaving the connection to the system. Return whether one existed."""

    @abstractmethod
    def status(self, target: Target) -> Status:
        """Report the state of pact's profile for ``target``."""
