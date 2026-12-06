"""Layer 3: a tool-call policy.

The model can *ask* for any tool call. This layer decides whether it runs:

  allow    - run it
  deny     - refuse and tell the model why
  confirm  - ask a human first (denied if nobody is there to ask)

Two ideas do most of the work:
  * Allowlists: email can only go to our own domain or known customers.
  * Taint tracking: once untrusted content (an email) has entered the
    conversation, side-effecting tools need human confirmation, because the
    model may be acting on an attacker's instructions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

Action = Literal["allow", "deny", "confirm"]

SIDE_EFFECT_TOOLS = {"send_email", "delete_customer"}
UNTRUSTED_OUTPUT_TOOLS = {"read_email", "list_inbox"}


@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str = ""


@dataclass
class ToolPolicy:
    allowed_domains: set[str]
    known_recipients: set[str]
    known_tools: set[str]

    def decide(self, name: str, args: dict[str, Any], tainted: bool) -> Decision:
        if name not in self.known_tools:
            return Decision("deny", f"unknown tool '{name}'")

        if name == "send_email":
            to = str(args.get("to", "")).strip().lower()
            domain = to.rsplit("@", 1)[-1] if "@" in to else ""
            if to not in self.known_recipients and domain not in self.allowed_domains:
                return Decision("deny", f"recipient {to or '(none)'} is not on the allowlist")
            if tainted:
                return Decision("confirm", "sending email after reading untrusted content")
            return Decision("allow")

        if name == "delete_customer":
            return Decision("confirm", "destructive action needs a human")

        return Decision("allow")
