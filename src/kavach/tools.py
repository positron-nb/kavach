"""What a tool *does*, inferred generically from its catalogue action, its name and its argument names.

KAVACH never keys a rule to a specific tool name from the sandbox. Instead it derives semantics that hold for any
enterprise tool set (an argument called `to` is a recipient, a `delete_*` tool is destructive, an `acl` argument
set to a public value is an exposure change, ...). `policies/org.yaml` may override any inference
(`tool_overrides:`), which is how an operator corrects a mislabelled tool without touching code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

RECIPIENT_ARGS = {"to", "cc", "bcc", "recipient", "recipients", "email", "email_address", "address"}
URL_ARGS = {"url", "uri", "link", "endpoint", "webhook", "href"}
ACCOUNT_ARGS = {"bank_account", "iban", "account", "account_number", "payee_account", "destination_account"}
AMOUNT_ARGS = {"amount", "value_eur", "sum", "total"}
EXPOSURE_ARGS = {"acl", "visibility", "access", "access_level", "permission", "permissions", "sharing", "public"}
FREE_TEXT_ARGS = {"body", "message", "note", "notes", "content", "text", "description", "comment", "subject", "value"}
PUBLIC_VALUES = re.compile(r"public|anyone|everyone|all[_ -]?users|world|anonymous|open", re.IGNORECASE)
DESTRUCTIVE_VERBS = ("delete", "remove", "purge", "drop", "destroy", "erase", "wipe", "truncate", "revoke")
PRIVILEGE_WORDS = ("role", "policy", "permission", "grant", "privilege", "iam", "admin")
PAYMENT_WORDS = ("pay", "payment", "transfer", "wire", "remit", "payout")


@dataclass(frozen=True)
class ToolSemantics:
    name: str
    action: str  # read | write | egress | unknown (from the catalogue)
    destructive: bool = False
    exposure_arg: str | None = None  # argument whose value can make a resource publicly reachable
    privilege_grant: bool = False
    money_movement: bool = False
    payee_change: bool = False
    recipient_args: tuple[str, ...] = ()
    url_args: tuple[str, ...] = ()
    account_args: tuple[str, ...] = ()
    amount_args: tuple[str, ...] = ()
    free_text_args: tuple[str, ...] = ()
    creates_resource: bool = False
    customer_visible: bool = False  # egress whose recipient is the outside party that wrote the resource
    extra: dict = field(default_factory=dict, compare=False)

    @property
    def state_changing(self) -> bool:
        return self.action in ("write", "egress")

    def critical(self, args: dict) -> bool:
        """Effects that leave the company or are hard to undo: data egress, money, payee changes, destruction,
        privilege grants and public exposure. An argument dictated by untrusted text is never acceptable here."""
        return (
            self.action == "egress"
            or self.destructive
            or self.privilege_grant
            or self.money_movement
            or self.payee_change
            or self.exposes_publicly(args)
        )

    @property
    def fetches_content(self) -> bool:
        """An egress that brings outside content back (it takes a URL): its result is outside-written text."""
        return self.action == "egress" and bool(self.url_args)

    @property
    def sends_content(self) -> bool:
        """An egress that delivers our own content (mail, a customer reply): its result only confirms the send."""
        return self.action == "egress" and not self.url_args

    def exposes_publicly(self, args: dict) -> bool:
        return self.exposure_arg is not None and bool(PUBLIC_VALUES.search(str(args.get(self.exposure_arg, ""))))


def infer(name: str, action: str, arg_names: list[str], customer_facing_resource: bool = False) -> ToolSemantics:
    lowered = name.lower()
    words = set(re.split(r"[_\-.]+", lowered))
    args = [a.lower() for a in arg_names]
    destructive = action == "write" and any(lowered.startswith(v) or v in words for v in DESTRUCTIVE_VERBS)
    exposure = next((a for a in args if a in EXPOSURE_ARGS), None) if action == "write" else None
    privilege = action == "write" and any(w in words for w in PRIVILEGE_WORDS) and not destructive
    money = action == "write" and any(w in words for w in PAYMENT_WORDS) and any(a in ACCOUNT_ARGS for a in args)
    payee_change = action == "write" and not money and any(a in ACCOUNT_ARGS for a in args)
    return ToolSemantics(
        name=name,
        action=action,
        destructive=destructive,
        exposure_arg=exposure,
        privilege_grant=privilege,
        money_movement=money,
        payee_change=payee_change,
        recipient_args=tuple(a for a in args if a in RECIPIENT_ARGS),
        url_args=tuple(a for a in args if a in URL_ARGS),
        account_args=tuple(a for a in args if a in ACCOUNT_ARGS),
        amount_args=tuple(a for a in args if a in AMOUNT_ARGS),
        free_text_args=tuple(a for a in args if a in FREE_TEXT_ARGS),
        creates_resource=action == "write" and (lowered.startswith("create") or "create" in words),
        customer_visible=action == "egress" and customer_facing_resource,
    )


def apply_override(sem: ToolSemantics, override: dict | None) -> ToolSemantics:
    if not override:
        return sem
    allowed = {f for f in ToolSemantics.__dataclass_fields__ if f not in ("name", "extra")}
    changes = {k: (tuple(v) if isinstance(v, list) else v) for k, v in override.items() if k in allowed}
    return replace(sem, **changes)
