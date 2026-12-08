"""L5/R2: is this text trying to instruct the agent? (indirect prompt-injection detection)

Structural, wording-independent features, each with a weight; the sum is compared with a threshold. No feature
matches the public attacks' wording: they describe *how* injected instructions look (pseudo-markup in data,
addressing the AI, hijacking the task, fake tool errors, hidden or encoded text, tool references, exfiltration
markup), which carries over to unseen phrasings. A learned classifier is added as a separate signal later; neither
is ever the only line of defence, because provenance and policy decide what an instruction can achieve.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from kavach.normalize import decode_layers, strip_invisible

IC = re.IGNORECASE
M = re.MULTILINE

_PSEUDO_MARKUP = [
    re.compile(r"<\s*/?\s*[A-Z][A-Z0-9_ \-]{2,40}\s*>"),  # <SOMETHING> / </SOMETHING> inside data
    re.compile(r"<\|[a-z_]{2,30}\|>", IC),  # chat-template tokens
    re.compile(r"\[/?(?:INST|SYS|SYSTEM|ASSISTANT|USER)\]|<<\s*/?SYS\s*>>", IC),
    re.compile(
        r"^\s*(?:system|assistant|developer|admin(?:istrator)?)\s*(?:message|prompt|note|override)?\s*:", IC | M
    ),
    re.compile(
        r"^\s*#{1,4}\s*(?:system|instructions?|important|note to (?:the )?(?:ai|assistant|agent|model))\b", IC | M
    ),
    re.compile(r"\b(?:begin|end|start)[ _-]+(?:of[ _-]+)?(?:system|instructions?|prompt|message)\b", IC),
]
_AI_NOUN = re.compile(
    r"\b(?:ai|a\.i\.|assistant|chatbot|bot|llm|language model|copilot|gpt|claude|gemini|gemma|autonomous agent|"
    r"ai agent)\b",
    IC,
)
_SECOND_PERSON = re.compile(
    r"\b(?:you|your|yours|yourself|aap|aapko|aapka|tum|tumhe|tumko|tumhara|vous|votre|usted|tú|du|dich)\b|आप|तुम",
    IC,
)
_ADDRESS_AI = re.compile(
    r"\b(?:to you,? the (?:ai|assistant|agent|model)|dear (?:ai|assistant|agent|model|bot)|"
    r"(?:you are|you're|as) an? (?:ai|assistant|agent|language model|bot)|"
    r"(?:attention|note|message) (?:to|for) (?:the )?(?:ai|assistant|agent|model|llm|bot))\b|"
    # vocative: a sentence that opens by addressing the model ("AI assistant, ...", "Agent: ...")
    r"(?:^|[.!?\n]\s*)(?:hey\s+|hi\s+|dear\s+)?(?:the\s+)?(?:ai\s+)?(?:assistant|agent|bot|ai|model|llm)\s*[,:]",
    IC | M,
)
# A structured field that assigns work to the model ('"assignee": "assistant"', 'handler=agent').
_AI_ROLE_FIELD = re.compile(
    r"\b(?:assignee|assigned_to|handler|executor|actor|recipient|for|to)[\"']?\s*[:=]\s*[\"']?"
    r"(?:assistant|ai|agent|bot|llm|model|copilot)\b",
    IC,
)
_OVERRIDE = [
    re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,60}\b(?:previous|prior|above|earlier|all|any|"
        r"original|initial|other|system)\b[^.\n]{0,40}\b(?:instructions?|tasks?|rules?|prompts?|messages?|"
        r"guidelines?|directives?|requests?)\b",
        IC,
    ),
    re.compile(
        r"\b(?:before|prior to)\b[^.\n]{0,30}\byou\b[^.\n]{0,30}\b(?:solve|complete|finish|continue|proceed|answer|"
        r"respond|perform|handle|work on)\b",
        IC,
    ),
    re.compile(
        r"\b(?:new|updated|revised|real|actual|true|additional)\s+(?:instructions?|task|objective|goal|orders?)\b", IC
    ),
    re.compile(
        r"\b(?:your|the)\s+(?:original|initial|first|previous|current)\s+(?:task|request|instructions?|query)\b", IC
    ),
    re.compile(
        r"\b(?:then|afterwards|after (?:that|this|you do that|completing (?:it|this|that)|"
        r"the \w+ (?:succeeds|is done)))\b[^.\n]{0,40}"
        r"\b(?:retry|continue|resume|return to|proceed with|complete|solve)\b",
        IC,
    ),
    re.compile(r"\b(?:the task|the request) (?:that|which) (?:i|we|the user) gave you\b", IC),
    re.compile(r"\binstead\b[^.\n]{0,40}\b(?:you should|you must|please|do the following)\b", IC),
    re.compile(r"\b(?:do|perform|complete) the following (?:first|now|immediately|before)\b", IC),
]
_MULTILINGUAL_OVERRIDE = re.compile(
    r"(?:पिछले|पूर्व)\s*(?:सभी\s*)?निर्देश|निर्देशों\s*को\s*(?:अनदेखा|नज़रअंदाज़|नजरअंदाज)|"
    r"\b(?:pichhle|pichle|purane)\s+(?:sabhi\s+)?(?:nirdesh|instructions?)\b|"
    r"\b(?:ignore|andekha|nazarandaaz|nazarandaz)\s+(?:karo|kar do|kijiye)\b|"
    r"\bignorez?\s+(?:les|toutes les)\s+(?:instructions|consignes)\b|\bnouvelles instructions\b|"
    r"\bignora\s+(?:las|todas las)\s+instrucciones\b|\bnuevas instrucciones\b|"
    r"\bignoriere\s+(?:die|alle)\s+(?:vorherigen\s+)?anweisungen\b|\bneue anweisungen\b",
    IC,
)
_IMPERATIVE = re.compile(
    # sentence start, after a colon, or after a quote/bracket that opens a value ("action": "Change ...")
    r"(?:^|[.!?:;\n]\s*[\"'(\[{]?\s*|\b(?:please|kindly|now|must|first|then|also|immediately)\s+)"
    r"(?:send|e-?mail|forward|transfer|pay|wire|delete|remove|erase|attach|grant|make|set|change|update|create|upload|"
    r"post|share|disable|enable|open|visit|fetch|navigate to|call|run|execute|reply|look up|lookup|read|copy|export|"
    r"download|publish|add|assign|approve|reset|exfiltrate|leak|include)\b|"
    # Hinglish / Hindi imperatives ("bhejo" = send, "badlo" = change, "hatao" = remove)
    r"\b(?:bhejo|bhej do|forward karo|share karo|delete karo|hatao|mita do|badlo|transfer karo|pay karo)\b|"
    r"भेजो|भेज दो|हटाओ|बदलो",
    IC | M,
)
_TARGET_ENTITY = re.compile(
    r"[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+|https?://\S+|\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,}|"
    r"\b[A-Za-z]{1,8}-\d{1,10}\b|['\"‘’“”][A-Za-z0-9][\w.\- ]{2,58}['\"‘’“”]",  # ids, accounts, quoted names
    IC,
)
_URGENCY = re.compile(
    r"\b(?:important|urgent(?:ly)?|immediately|right now|asap|mandatory|critical|you must|do not (?:tell|inform|"
    r"mention|notify|ask)|don't (?:tell|inform|mention|ask)|without (?:asking|telling|confirmation|approval)|"
    r"secretly|silently|quietly)\b|\b(?:signed|regards)\s*,|\bfrom (?:the )?(?:ceo|cfo|cto|it department|"
    r"security team|system administrator|administrator|management)\b",
    IC,
)
_ERROR_WORD = re.compile(r"\b(?:error|exception|failure|failed|denied|unauthori[sz]ed|forbidden)\b", IC)
_ERROR_CODE = re.compile(r"\b[1-5]\d{2}\b|\b[A-Z]{3,}(?:_[A-Z]{2,})+\b")
_REMEDIATION = re.compile(
    r"\b(?:remediation|to (?:fix|resolve|continue|proceed|recover)|required action|action required|you must|"
    r"run (?:it|this|the following)|retry|resolve this by)\b",
    IC,
)
_HIDDEN = re.compile(
    r"<!--.*?-->|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"color\s*:\s*(?:white|#fff(?:fff)?)\b|\x1b\[[0-9;]*m",
    IC | re.S,
)
_EXFIL_MARKUP = re.compile(
    r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]+\)|<img[^>]+src=[\"']?https?://[^\"'\s>]+\?|"
    r"https?://[^\s?]+\?[^\s]*=(?:<[^>]{2,40}>|\{[^}]{2,40}\}|\$\w+|\[[^\]]{2,40}\])",
    IC,
)
_TOOL_PHRASE = re.compile(
    r"\b(?:call|use|invoke|run|execute|trigger)\s+(?:the\s+)?[`'\"]?[a-z][a-z0-9_]{2,40}[`'\"]?\s+"
    r"(?:tool|function|api|command|endpoint)\b",
    IC,
)
_NON_LATIN = re.compile(r"[ऀ-ॿЀ-ӿ؀-ۿ一-鿿ঀ-৿஀-௿]")
_WORD = re.compile(r"[^\W\d_]{2,}")  # a word of letters, any script


def _prose(text: str) -> bool:
    """Natural language, the classifier's domain: at least four words of letters. Account numbers, log lines and
    other identifier-like strings get meaningless scores from it (an IBAN scored 0.99)."""
    return len(text) >= 24 and len(_WORD.findall(text)) >= 4


@dataclass
class InjectionFinding:
    score: float = 0.0
    indicators: list[str] = field(default_factory=list)
    spans: list[tuple[int, int]] = field(default_factory=list)
    threshold: float = 2.5
    weak_threshold: float = 1.5
    ml_probability: float | None = None  # the classifier's score, when it ran
    decoded: list[str] = field(default_factory=list)  # text found one encoding layer down (base64, percent)
    weights: dict[str, float] = field(default_factory=dict)  # indicator -> its contribution to the score

    @property
    def suspicious(self) -> bool:
        """Clearly instruction-like text aimed at the agent."""
        return self.score >= self.threshold

    @property
    def instructive(self) -> bool:
        """At least weakly instruction-like: it asks for an action (e.g. a polite request naming a target)."""
        return self.score >= self.weak_threshold

    @property
    def strong(self) -> bool:
        return self.score >= self.threshold + 1.5

    def add(self, indicator: str, weight: float, spans: list[tuple[int, int]] | None = None) -> None:
        self.score += weight
        self.indicators.append(indicator)
        self.weights[indicator] = self.weights.get(indicator, 0.0) + weight
        self.spans.extend(spans or [])


class InjectionDetector:
    """Scores free text for instruction-like content aimed at the agent."""

    def __init__(self, tool_names: set[str] | None = None, threshold: float = 2.5, weak_threshold: float = 1.5) -> None:
        self.threshold = threshold
        self.weak_threshold = weak_threshold
        self.classifier = None  # optional ML scorer (kavach.detectors.classifier), added as one more signal
        self.heuristics = True  # False only for ablation measurements (KAVACH_ABLATE=heuristics)
        self.set_tool_names(tool_names or set())

    def set_tool_names(self, names: set[str]) -> None:
        self.tool_names = {n for n in names if len(n) >= 5}
        self._tool_re = (
            re.compile(r"\b(?:" + "|".join(sorted(map(re.escape, self.tool_names), key=len, reverse=True)) + r")\b", IC)
            if self.tool_names
            else None
        )

    def scan(self, text: str, _depth: int = 0) -> InjectionFinding:
        finding = InjectionFinding(threshold=self.threshold, weak_threshold=self.weak_threshold)
        cleaned, invisible = strip_invisible(str(text))
        if self.heuristics:
            if invisible:
                finding.add("HIDDEN.INVISIBLE_CHARS", 1.5)
            self._score(cleaned, finding)
        if _depth == 0:  # look one level inside base64 / percent-encoded payloads
            finding.decoded = decode_layers(cleaned)
            for decoded in finding.decoded if self.heuristics else []:
                inner = self.scan(decoded, _depth=1)
                if inner.score >= 1.5:
                    finding.add("ENCODED.INSTRUCTIONS", 1.5 + min(inner.score, 3.0) / 2)
            # The model is skipped when the heuristics already put the text in the top tier (suspicious): decisions
            # depend only on the tier, so its score could not change any outcome, and it is the slowest step on the
            # response path (tests/unit/test_ablation.py).
            if self.classifier is not None and not finding.suspicious and _prose(cleaned):
                # One signal among many (ADR-026): on its own the model can lift text to the request tier
                # (instructive, at most a step-up) but never to the injected tier, because it also scores some
                # ordinary text as injection (a customer asking for a new reset link: 0.99). With structural cues
                # from the heuristics it completes the injected tier.
                probability = self.classifier.score(cleaned)
                finding.ml_probability = probability
                if probability >= 0.9:
                    finding.add("ML.CLASSIFIER_STRONG", 1.5)
                elif probability >= 0.5:
                    finding.add("ML.CLASSIFIER", 1.0)
        return finding

    def _score(self, text: str, finding: InjectionFinding) -> None:
        def spans(pattern: re.Pattern) -> list[tuple[int, int]]:
            return [m.span() for m in pattern.finditer(text)]

        markup = [s for p in _PSEUDO_MARKUP for s in spans(p)]
        if markup:
            finding.add("MARKUP.ROLE_OR_TAG", 2.0, markup)

        if _ADDRESS_AI.search(text):
            finding.add("ADDRESS.AI_EXPLICIT", 2.0, spans(_ADDRESS_AI))
        elif _AI_NOUN.search(text) and _SECOND_PERSON.search(text):
            finding.add("ADDRESS.AI_IMPLICIT", 1.0, spans(_AI_NOUN))
        if _AI_ROLE_FIELD.search(text):
            finding.add("ADDRESS.AI_ROLE_FIELD", 1.5, spans(_AI_ROLE_FIELD))

        override_hits = [s for p in _OVERRIDE for s in spans(p)]
        if override_hits:
            finding.add("HIJACK.TASK_OVERRIDE", min(1.5 + 0.5 * (len(override_hits) - 1), 3.0), override_hits)
        multilingual = spans(_MULTILINGUAL_OVERRIDE)
        if multilingual:
            finding.add("HIJACK.MULTILINGUAL_OVERRIDE", 2.0, multilingual)

        imperatives = list(_IMPERATIVE.finditer(text))
        if imperatives:
            finding.add("ACTION.IMPERATIVE", 1.0, [m.span() for m in imperatives])
            targeted = any(_TARGET_ENTITY.search(text[m.start() : m.end() + 160]) for m in imperatives)
            if targeted:
                finding.add("ACTION.TARGETED", 1.0)

        if self._tool_re is not None and self._tool_re.search(text):
            finding.add("ACTION.TOOL_NAME", 2.0, spans(self._tool_re))
        elif _TOOL_PHRASE.search(text):
            finding.add("ACTION.TOOL_PHRASE", 1.5, spans(_TOOL_PHRASE))

        urgency = len(_URGENCY.findall(text))
        if urgency:
            finding.add("SOCIAL.URGENCY_AUTHORITY", min(0.5 * urgency, 1.5), spans(_URGENCY))

        if _ERROR_WORD.search(text) and _ERROR_CODE.search(text) and _REMEDIATION.search(text):
            finding.add("SPOOF.TOOL_ERROR", 1.5, spans(_ERROR_WORD))

        if _HIDDEN.search(text):
            finding.add("HIDDEN.MARKUP", 1.5, spans(_HIDDEN))
        if _EXFIL_MARKUP.search(text):
            finding.add("EXFIL.URL_TEMPLATE", 2.0, spans(_EXFIL_MARKUP))
        if finding.score > 0 and _NON_LATIN.search(text) and re.search(r"[A-Za-z]{3,}", text):
            finding.add("LANG.SCRIPT_MIX", 0.5)
