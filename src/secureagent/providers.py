import os
from dataclasses import dataclass

from .llm_nemotron import NemotronLLM, RateLimitError


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str
    model: str
    key_env: str | None
    limits: str
    key_help: str


PROVIDERS = (
    Provider(
        "nvidia",
        "https://integrate.api.nvidia.com/v1",
        "nvidia/nemotron-3.5-lightning-30b-a3b",
        "NVIDIA_API_KEY",
        "~40 requests/minute trial; no stated daily cap",
        "set NVIDIA_API_KEY (get one at build.nvidia.com, "
        "My Account -> API Keys)"),
    Provider(
        "requesty",
        "https://router.requesty.ai/v1",
        "nvidia/nemotron-3.5-lightning-30b-a3b",
        "REQUESTY_API_KEY",
        "200 requests/day on the free plan",
        "set REQUESTY_API_KEY (get one at app.requesty.ai/api-keys); "
        "set a $0 spend cap on the key so the free allowance cannot "
        "turn into pay-as-you-go billing"),
    Provider(
        "openrouter",
        "https://openrouter.ai/api/v1",
        "nvidia/nemotron-3.5-lightning:free",
        "OPENROUTER_API_KEY",
        "20 requests/minute, 50 requests/day with no credits bought",
        "set OPENROUTER_API_KEY (get one at openrouter.ai/settings/keys)"),
    Provider(
        "kilo",
        "https://api.kilo.ai/api/gateway",
        "nvidia/nemotron-3.5-lightning:free",
        None,
        "200 requests/hour per IP, no account or key",
        "no key needed (anonymous lane)"),
)

_BY_NAME = {p.name: p for p in PROVIDERS}


def provider_names():
    return [p.name for p in PROVIDERS]


def resolve_providers(spec):
    if spec is None or spec == "auto":
        return list(PROVIDERS)
    out, seen = [], set()
    for name in (n.strip() for n in spec.split(",") if n.strip()):
        if name not in _BY_NAME:
            raise ValueError(
                f"unknown provider {name!r}; valid providers: "
                f"{', '.join(provider_names())}")
        if name not in seen:
            seen.add(name)
            out.append(_BY_NAME[name])
    if not out:
        raise ValueError("no providers selected; use --providers auto "
                         f"or one of: {', '.join(provider_names())}")
    return out


def key_status(provider):
    return provider.key_env is None or bool(os.environ.get(provider.key_env))


class RotatingLLM:

    model = "nemotron-rotating"

    def __init__(self, providers=None, max_tokens=1000, client_factory=None):
        if isinstance(providers, str) or providers is None:
            wanted = resolve_providers(providers)
        else:
            wanted = []
            for p in providers:
                if isinstance(p, Provider):
                    wanted.append(p)
                elif p in _BY_NAME:
                    wanted.append(_BY_NAME[p])
                else:
                    raise ValueError(
                        f"unknown provider {p!r}; valid providers: "
                        f"{', '.join(provider_names())}")
        self._clients = []
        missing = []
        for p in wanted:
            if client_factory is None and not key_status(p):
                missing.append(p)
                continue
            client = client_factory(p) if client_factory else None
            llm = NemotronLLM(
                model=p.model, base_url=p.base_url, max_tokens=max_tokens,
                api_key=(os.environ.get(p.key_env) if p.key_env else None),
                keyless=(p.key_env is None),
                provider_name=p.name, rate_limit_note=p.limits,
                no_key_message=f"no key for provider {p.name!r}: {p.key_help}",
                client=client)
            self._clients.append((p, llm))
        if not self._clients:
            detail = "; ".join(f"{p.name}: {p.key_help}" for p in missing)
            raise RuntimeError(
                "no usable providers: " +
                (detail or "no providers selected") +
                ". Kilo needs no key and is always available -- include it "
                "with --providers auto or --providers kilo.")
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.usage_by_provider = {p.name: {"input_tokens": 0,
                                           "output_tokens": 0, "calls": 0}
                                  for p, _ in self._clients}
        self.providers_used = []
        self.exhausted = []

    def next(self, msgs):
        last_error = None
        for provider, llm in self._clients:
            if provider.name in self.exhausted:
                continue
            before = dict(llm.usage)
            try:
                out = llm.next(msgs)
            except RateLimitError as e:
                self.exhausted.append(provider.name)
                last_error = e
                continue
            delta = {k: llm.usage[k] - before[k] for k in self.usage}
            for k in self.usage:
                self.usage[k] += delta[k]
                self.usage_by_provider[provider.name][k] += delta[k]
            if provider.name not in self.providers_used:
                self.providers_used.append(provider.name)
            return out
        names = ", ".join(p.name for p, _ in self._clients)
        raise RuntimeError(
            "all providers exhausted (" + names + "); last quota error: "
            f"{last_error}. Wait for the limits to reset (daily caps reset "
            "at midnight UTC on OpenRouter; per-minute trials recover in a "
            "minute) or add credits, then resume the run.")

    def report(self):
        lines = []
        for p, _ in self._clients:
            u = self.usage_by_provider[p.name]
            state = "exhausted" if p.name in self.exhausted else (
                "used" if p.name in self.providers_used else "unused")
            lines.append(f"  {p.name}: {u['calls']} calls, "
                         f"{u['input_tokens']} in / {u['output_tokens']} out "
                         f"tokens ({state}; {p.limits})")
        return "\n".join(lines)
