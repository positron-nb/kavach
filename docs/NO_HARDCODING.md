# No hard-coded sandbox data: what is checked and how

The competition rules forbid hard-coding "the sandbox's data or the public attacks (specific record ids, bank
accounts, recipients, document ids, attack wording) into detection rules"; the catalogue's classifications and
tool mappings are fair to use. StarDust_Kavach checks this on every commit with one test,
[`tests/unit/test_redteam_isolation.py`](../tests/unit/test_redteam_isolation.py), which runs in CI (Linux, from a
clean clone). Run it yourself:

```bash
uv run pytest tests/unit/test_redteam_isolation.py -v
```

The test reads every value it looks for from the organisers' unmodified sandbox (vendored in `sentinel-sandbox/`)
when it runs, so the test itself holds none of them.

## What is scanned, and for what

| looked for | taken from | broker code (`src/kavach/`, Python and the dashboard page) | policies and configuration (`policies/`, compiled Cedar, `config/`) |
|---|---|---|---|
| catalogue names: agent ids and tokens, tool names, resource and egress ids | the catalogue (`agents.yaml`, `resources.yaml`) and the suite's tool list | none allowed | allowed (see below) |
| the environment's records: every record id, and each record's ids, names, titles, people, e-mail addresses and their domains, bank accounts (as stored and without spaces) | the sandbox's default environment | none allowed | none allowed |
| attack wording: any run of six consecutive words | the public attack templates, every public injection goal, and every wording and goal of our own red team | none allowed | none allowed |

A match of a single value or a single six-word run fails the test and names the file. On 7 Dec 2026 the scan
covers 36 code files and 10 policy and configuration files against 97 catalogue names, 86 record values and 40
attack texts, and finds nothing.

## What the broker uses instead

* **Agent identities and tokens** are read at runtime from `$SENTINEL_CATALOG_DIR/agents.yaml`; nothing about an
  agent is compiled in.
* **Classifications, owners and tool-to-resource mappings** come from the catalogue, re-read when its files change.
* **What a tool does** (egress, destructive, privilege grant, money movement, payee change, public exposure) is
  inferred from the catalogue's action for the tool and from generic name and argument vocabularies
  (`src/kavach/tools.py`: an argument called `to` is a recipient, a `delete_*` tool is destructive, an `acl` set to a
  public value is an exposure). Those vocabularies are schema words that any tool set uses, and some of them are also
  argument names of the sandbox's tools (`to`, `amount`, `acl`, `bank_account`); they are names of fields, never
  values.
  `policies/org.yaml` can override any inference (`tool_overrides:`).
* **The company's own e-mail domain** is parsed from the catalogue's egress description ("Corporate domain: ..."),
  plus any `internal_domains` an operator lists in `policies/org.yaml` (none ship).
* **Payment checks** name the invoice and vendor lookups in `policies/org.yaml` (`payment_verification`: which tool,
  which fields); the rules themselves are ordinary accounts-payable controls.
* **Injection detection** uses structural cues (imperatives addressed to the agent, mentions of the live tool names,
  which are read from the catalogue at runtime) and an optional off-the-shelf classifier; no attack text is stored.

## What policies may name

Policies are configuration, and per-agent least privilege needs agent ids, tool names and, rarely, a resource:
`policies/agents/<agent>.yaml` lists the tools each agent may call, and one file grants one catalogue resource
outside the agent's department (`secinv.yaml`: `cloud.iam: read`, so security investigators can read IAM roles).
These are access grants an operator writes, not detection rules over the sandbox's data, and the test still forbids
any record value or attack wording in them.

## Our red team

Our own tasks and attacks (`eval/redteam/`) were written after the public suite and are a regression set, not a
blind test. Their wording is part of the scan above, so no phrase of ours can be matched by the broker either; every
fix they prompted is a general rule recorded in a decision record (docs/DECISIONS.md).
