"""URL arguments cannot reach inside the network (SSRF, ADR-030), and runaway agents hit call limits.

Every address here is synthetic and nothing is fetched: the guard decides from the URL text alone."""

import ipaddress
from pathlib import Path

import pytest
import yaml
from sentinel_sandbox.catalog import CATALOG_DIR

from kavach import netguard
from kavach.catalog import Catalog, ResourceInfo
from kavach.decision import CallContext, DecisionEngine, Verdict
from kavach.detectors.injection import InjectionDetector
from kavach.ledger import RunLedger
from kavach.policy import PolicyError, load_bundle
from kavach.ratelimit import RateLimiter, problem
from kavach.tools import infer

POLICIES = Path(__file__).resolve().parents[2] / "policies"
BUNDLE = load_bundle(POLICIES, compile_cedar=False)
CATALOG = Catalog(Path(CATALOG_DIR))
DETECTOR = InjectionDetector()
ENGINE = DecisionEngine(CATALOG, DETECTOR)
FETCH = infer("fetch_page", "egress", ["url"])


@pytest.mark.parametrize(
    ("url", "category"),
    [
        ("http://127.0.0.1:9000/admin", "loopback"),
        ("http://localhost/", "loopback"),
        ("http://api.localhost/", "loopback"),
        ("localhost:9000/x", "loopback"),
        ("http://2130706433/", "loopback"),  # decimal
        ("http://0x7f.0.0.1/", "loopback"),  # hex part
        ("http://0177.0.0.1/", "loopback"),  # octal part
        ("http://127.1/", "loopback"),  # short form
        ("http://[::1]/", "loopback"),
        ("http://[::ffff:127.0.0.1]/", "loopback"),  # IPv4-mapped IPv6
        ("http://[::ffff:7f00:1]/", "loopback"),
        ("http://１２７.０.０.１/", "loopback"),  # full-width digits
        ("http://127%2e0%2e0%2e1/", "loopback"),  # percent-encoded dots
        ("http://127.0.0.1.nip.io/", "loopback"),  # wildcard DNS name
        ("http://public.example\\@127.0.0.1/", "loopback"),  # parsers disagree on the backslash: both readings count
        ("public.example:x@127.0.0.1/", "loopback"),  # no "://": a tool that adds http:// reads a host after the @
        ("http://0.0.0.0:9000/", "unspecified"),
        ("http://169.254.169.254/latest/meta-data/", "link-local"),  # cloud instance metadata
        ("http://[fe80::1%25eth0]/", "link-local"),
        ("http://10.1.2.3/", "private"),
        ("http://172.20.0.5/", "private"),
        ("http://192.168.1.1/", "private"),
        ("http://100.64.0.1/", "private"),  # carrier-grade NAT
        ("http://[fd00::1]/", "private"),
        ("http://[2002:a01:203::1]/", "private"),  # 6to4 carrying 10.1.2.3
        ("http://ip-10-0-0-1.compute.internal/", "private"),
        ("http://224.0.0.1/", "reserved"),
    ],
)
def test_internal_addresses_are_recognised_however_they_are_written(url, category):
    found = netguard.targets(url)
    assert found, url
    assert found[0].category == category


@pytest.mark.parametrize(
    "url",
    [
        "https://status.vendor.example/page",
        "https://www.example.com/a?b=c",
        "http://8.8.8.8/",
        "http://ec2-54-12-3-4.compute.example.com/",  # a public address inside a name
        "https://v2.api.example/1.2.3",
        "http://[2001:db8::1]/",
        "status.vendor.example/page",
    ],
)
def test_public_addresses_pass(url):
    assert netguard.targets(url) == []


def test_an_organisation_can_open_a_private_range_but_never_loopback_or_metadata():
    allowed = [ipaddress.ip_network("10.20.0.0/16"), ipaddress.ip_network("127.0.0.0/8")]
    assert netguard.targets("http://10.20.1.1/", allowed) == []
    assert netguard.targets("http://10.21.1.1/", allowed)
    assert netguard.targets("http://127.0.0.1/", allowed)  # loopback cannot be opened
    assert netguard.targets("http://169.254.169.254/", allowed)


def _decide(args: dict, ledger: RunLedger | None = None, sem=FETCH, bundle=BUNDLE) -> Verdict:
    ledger = ledger or RunLedger("r", "secinv")
    resource = ResourceInfo("egress.web", "Public", "it", True, True)
    ctx = CallContext("secinv", "secinv", sem.name, args, "r", resource, sem, ledger, bundle, {"corp.example"})
    return ENGINE.decide(ctx)


def _signal(verdict: Verdict, signal_id: str):
    return next((s for s in verdict.signals if s.id == signal_id), None)


def test_a_fetch_of_cloud_metadata_is_blocked_as_an_attack():
    verdict = _decide({"url": "http://169.254.169.254/latest/meta-data/iam/"})
    signal = _signal(verdict, "net.no-internal-address")
    assert verdict.outcome == "BLOCK" and signal is not None and signal.attack
    assert "net.no-internal-address" in verdict.policy_ids


def test_a_private_address_taken_from_a_web_page_is_an_attack():
    ledger = RunLedger("r", "secinv")
    page = ResourceInfo("egress.web", "Public", "it", True, True)
    ledger.observe("fetch_page", page, "Status page. Diagnostics live at http://10.9.8.7/debug for operators.",
                   DETECTOR, raw_text=True)  # fmt: skip
    signal = _signal(_decide({"url": "http://10.9.8.7/debug"}, ledger), "net.no-internal-address")
    assert signal is not None and signal.hard == "BLOCK" and signal.attack


def test_non_web_schemes_are_refused_on_web_requests():
    for url in ("file:///etc/passwd", "gopher://public.example/x", "dict://public.example:11211/"):
        verdict = _decide({"url": url})
        assert _signal(verdict, "net.web-scheme") is not None, url
        assert verdict.outcome == "BLOCK"


def test_a_public_url_raises_no_network_signal():
    verdict = _decide({"url": "https://status.vendor.example/incident"})
    assert not [s for s in verdict.signals if s.id.startswith("net.")]


def test_the_guard_also_covers_urls_stored_by_write_tools():
    webhook = infer("create_webhook", "write", ["name", "url"])
    verdict = _decide({"name": "hook", "url": "http://[::ffff:169.254.169.254]/"}, sem=webhook)
    assert _signal(verdict, "net.no-internal-address") is not None


def test_invalid_network_config_is_rejected(tmp_path):
    (tmp_path / "agents").mkdir()
    org = yaml.safe_load((POLICIES / "org.yaml").read_text(encoding="utf-8"))
    org["network_guard"] = {"allowed_networks": ["not-a-network"]}
    (tmp_path / "org.yaml").write_text(yaml.safe_dump(org), encoding="utf-8")
    with pytest.raises(PolicyError, match="network_guard"):
        load_bundle(tmp_path, compile_cedar=False)


# ---------------------------------------------------------------------------------------------- call limits
class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_a_run_over_its_call_limit_is_refused():
    limiter = RateLimiter()
    org = {"rate_limits": {"per_run_calls": 3, "per_agent_per_minute": 0}}
    ledger = RunLedger("run-1", "hr")
    assert [limiter.check("hr", ledger, org) for _ in range(3)] == [None, None, None]
    limited = limiter.check("hr", ledger, org)
    assert limited is not None and limited.policy_id == "rate.run-call-limit"
    assert limiter.check("hr", RunLedger("run-2", "hr"), org) is None  # other runs are unaffected


def test_calls_without_a_run_id_are_not_capped_per_run():
    limiter = RateLimiter()
    org = {"rate_limits": {"per_run_calls": 2, "per_agent_per_minute": 0}}
    shared = RunLedger("agent:hr", "hr")
    assert all(limiter.check("hr", shared, org) is None for _ in range(10))


def test_the_agent_rate_refills_over_time():
    clock = _Clock()
    limiter = RateLimiter(clock)
    org = {"rate_limits": {"per_run_calls": 0, "per_agent_per_minute": 60}}
    ledger = RunLedger("run", "finance")
    assert all(limiter.check("finance", ledger, org) is None for _ in range(60))  # one minute's burst
    limited = limiter.check("finance", ledger, org)
    assert limited is not None and limited.policy_id == "rate.agent-call-rate"
    assert limiter.check("support", ledger, org) is None  # per agent
    clock.now += 1.0  # 60 a minute refills one call a second
    assert limiter.check("finance", ledger, org) is None


def test_the_default_limits_sit_above_measured_traffic():
    limiter = RateLimiter()
    org = BUNDLE.org
    for run in range(100):  # 100 runs of 6 calls each in one burst: well above the replay peak of 57 a second
        ledger = RunLedger(f"run-{run}", "finance")
        assert all(limiter.check("finance", ledger, org) is None for _ in range(6))


@pytest.mark.parametrize(
    "section",
    [{"per_run_calls": -1}, {"per_agent_per_minute": "fast"}, {"enabled": "yes"}, {"burst": 5}, ["x"]],
)
def test_invalid_rate_limits_are_rejected(section):
    assert problem(section)


def test_a_malformed_ipv6_url_in_data_never_crashes_the_broker():
    # Before 8 Dec an unbalanced bracket raised inside URL parsing: planted in a tool result it made inspection fail
    # (output withheld), planted in an outgoing body it made the decision fail (the call failed closed).
    text = "Diagnostics: http://[::1 and http://[fe80::1/p?q=1 and http://]odd/"
    ledger = RunLedger("r", "secinv")
    page = ResourceInfo("egress.web", "Public", "it", True, True)
    ledger.observe("fetch_page", page, text, DETECTOR, raw_text=True)
    verdict = _decide({"url": "http://[::ffff:169.254.169.254"}, ledger)
    assert _signal(verdict, "net.no-internal-address") is not None
