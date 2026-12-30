"""Talk to any OpenAI-compatible chat API. Defaults to a small model on this machine."""
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_URL = "http://127.0.0.1:8080/v1"  # started by scripts/start_model.sh
DEFAULT_MODEL = "qwen3.5-4b"


class LLMUnavailable(RuntimeError):
    """No quota or no service. Scanner results are still reported."""


class LLM:
    def __init__(self, url=None, model=None, key=None, cache=".devguard_cache", pause=None):
        env = os.environ.get
        self.url = (url or env("DEVGUARD_BASE_URL") or DEFAULT_URL).rstrip("/")
        self.model = model or env("DEVGUARD_MODEL") or DEFAULT_MODEL
        self.key = key or env("DEVGUARD_API_KEY")
        self.cache = Path(cache) if cache else None
        # Seconds between requests, for hosted services with a rate limit.
        self.pause = float(env("DEVGUARD_PAUSE") or 0) if pause is None else pause
        self.calls = 0
        self.down = None

    def ask(self, system, user, length=2000, temperature=0):
        """Return the model's answer as a dict. `length` is the most tokens it may write."""
        if self.down:
            raise LLMUnavailable(self.down)
        question = {
            "model": self.model, "temperature": temperature, "max_tokens": int(os.environ.get("DEVGUARD_MAX_TOKENS") or length),
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        body = json.dumps(question).encode()
        saved = self.cache / (hashlib.sha256(self.url.encode() + body).hexdigest() + ".json") if self.cache else None
        if saved and saved.exists():
            return json.loads(saved.read_text(encoding="utf-8"))
        for _ in range(2):
            try:
                answer = json.loads(self._post(body))
            except ValueError:
                # Small models sometimes repeat themselves without end. The same question would do it again.
                body = json.dumps({**question, "temperature": 0.5}).encode()
                continue
            if isinstance(answer, dict):
                if saved:
                    self.cache.mkdir(parents=True, exist_ok=True)
                    saved.write_text(json.dumps(answer), encoding="utf-8")
                return answer
        raise ValueError("the AI did not return valid JSON")

    def _post(self, body):
        reason = ""
        for attempt in range(3):
            if self.calls:
                time.sleep(self.pause)
            self.calls += 1
            headers = {"Content-Type": "application/json"}
            if self.key:
                headers["Authorization"] = f"Bearer {self.key}"
            request = urllib.request.Request(self.url + "/chat/completions", body, headers)
            try:
                with urllib.request.urlopen(request, timeout=600) as response:
                    return json.load(response)["choices"][0]["message"]["content"] or ""
            except urllib.error.HTTPError as exc:
                reason = f"HTTP {exc.code} from the AI service"
                if exc.code != 429 and exc.code < 500:
                    break
                wait = exc.headers.get("Retry-After", "")
                wait = int(wait) if wait.isdigit() else 15 * (attempt + 1)
                if wait > 90:  # daily limit reached
                    reason = "the AI service's request limit is used up"
                    break
                if attempt < 2:
                    time.sleep(min(wait, 90) if self.pause else 0)
            except (OSError, KeyError, IndexError, TypeError) as exc:
                reason = f"could not use the AI service ({type(exc).__name__})"
        self.down = reason
        raise LLMUnavailable(reason)
