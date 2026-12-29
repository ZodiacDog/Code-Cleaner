"""
Code Cleaner - AI fix loop (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

    analyze -> machine-readable feedback (JSON) -> LLM rewrites the file -> re-analyze
    ... until the code passes (score >= min_score and nothing at/above fail_on severity)
    or max_iterations is reached. The best version seen is returned with the score history.

Providers implement `complete(system, user) -> str`:
  * OpenAICompatibleProvider - any /v1/chat/completions endpoint (OpenAI, xAI, Groq, Ollama,
    LM Studio, vLLM ...). The API key is read from an environment variable at call time;
    nothing is hard-coded. Uses only the Python standard library.
  * MockProvider - deterministic, offline: either replays scripted responses or applies
    built-in rewrite rules for common findings. Used by the tests (no network).
"""

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional, Sequence, Union

from .code_cleaner import CodeCleaner
from .core.base import AnalysisResult, IssueSeverity, Language, SEVERITY_ORDER

SEVERITY_NAMES = {'critical': IssueSeverity.CRITICAL, 'high': IssueSeverity.HIGH, 'medium': IssueSeverity.MEDIUM,
                  'low': IssueSeverity.LOW, 'info': IssueSeverity.INFO}

# Default advice when a finding carries no suggestion of its own
DEFAULT_FIXES = {
    'taint-command-injection': 'Pass an argument list (no shell) and validate/allow-list the input.',
    'taint-code-injection': 'Remove eval/exec on input; parse data with json/ast.literal_eval or a dispatch table.',
    'taint-sql-injection': 'Use a parameterized query: cursor.execute("... WHERE id = ?", (value,)).',
    'taint-path-traversal': 'Resolve the path and verify it stays inside an allowed base directory.',
    'taint-deserialization': 'Use a safe format (json) or a safe loader (yaml.safe_load).',
    'taint-xss': 'Escape output or assign to textContent instead of innerHTML.',
    'taint-ssrf': 'Validate the URL host against an allow-list.',
    'ai-hallucinated-import': 'Use a real, installed package or remove the import.',
    'ai-hallucinated-attribute': 'Call an API that exists in this module (check the documentation).',
    'ai-stub-function': 'Implement the function body.',
    'ai-not-implemented': 'Implement the function instead of raising NotImplementedError.',
    'ai-placeholder-text': 'Replace the placeholder with the real implementation.',
    'ai-todo-comment': 'Complete the TODO or remove the comment.',
    'ai-secret-token': 'Read the secret from an environment variable.',
    'ai-private-key': 'Remove the key from source code; load it from a secure store.',
    'ai-high-entropy-secret': 'Read the secret from an environment variable.',
    'ai-unused-function': 'Remove the unused function or call it.',
    'ai-unreachable-code': 'Remove the unreachable statements.',
    'ai-debugger': 'Remove the debugger call.',
    'ai-debug-print': 'Remove the debug print or use logging.',
}


# --------------------------------------------------------------------------
# Feedback + prompt
# --------------------------------------------------------------------------

def feedback(result: AnalysisResult, min_severity: IssueSeverity = IssueSeverity.LOW,
             limit: int = 50) -> List[Dict[str, Any]]:
    """Machine-readable findings for the model: rule_id, severity, line, message, suggested_fix."""
    items = []
    for i in sorted(result.issues, key=lambda i: (SEVERITY_ORDER.get(i.severity, 9), i.line)):
        if SEVERITY_ORDER.get(i.severity, 9) > SEVERITY_ORDER[min_severity]:
            continue
        rid = i.effective_rule_id
        items.append({
            'rule_id': rid,
            'severity': i.severity.value,
            'category': i.category.value,
            'line': i.line,
            'message': i.message,
            'suggested_fix': i.suggestion or DEFAULT_FIXES.get(rid) or 'Fix the problem described in message.',
            'cwe': i.cwe_id,
            'code': i.code or None,
        })
        if len(items) >= limit:
            break
    return items


SYSTEM_PROMPT = ("You are a careful senior engineer fixing code flagged by a static analyzer. "
                 "Fix every listed finding without changing the program's intended behaviour. "
                 "Do not add placeholders, TODOs, debug prints or new dependencies. "
                 "Return ONLY the complete corrected file inside one fenced code block.")


def build_prompt(code: str, language: Union[Language, str], findings: List[Dict[str, Any]],
                 iteration: int = 1, score: Optional[float] = None, grade: Optional[str] = None) -> Dict[str, str]:
    """Return {'system': ..., 'user': ...} for a chat model."""
    lang = language.value if isinstance(language, Language) else str(language)
    status = f"Current quality score: {score}/100, security grade: {grade}.\n" if score is not None else ''
    user = (f"Iteration {iteration}. Language: {lang}.\n{status}"
            f"Findings (JSON, most severe first):\n```json\n{json.dumps(findings, indent=2)}\n```\n\n"
            f"File to fix:\n```{lang}\n{code}\n```\n"
            "Respond with the full corrected file only, in a single fenced code block.")
    return {'system': SYSTEM_PROMPT, 'user': user}


FENCE = re.compile(r"```[ \t]*([\w+#.-]*)[ \t]*\n(.*?)```", re.S)


def extract_code(response: str) -> str:
    """Take the largest fenced block from a model response (or the whole text if none)."""
    blocks = FENCE.findall(response or '')
    if not blocks:
        return (response or '').strip('\n') + '\n'
    body = max((b for _, b in blocks), key=len)
    return body if body.endswith('\n') else body + '\n'


# --------------------------------------------------------------------------
# Providers
# --------------------------------------------------------------------------

class LLMProvider:
    """Interface: complete(system, user) -> model text."""

    name = 'base'

    def complete(self, system: str, user: str) -> str:  # pragma: no cover - interface
        raise NotImplementedError


class ProviderError(RuntimeError):
    pass


class OpenAICompatibleProvider(LLMProvider):
    """POST {base_url}/chat/completions with a Bearer key from an environment variable.

    base_url: default $CODE_CLEANER_LLM_BASE_URL or https://api.openai.com/v1
    model:    default $CODE_CLEANER_LLM_MODEL or 'gpt-4o-mini'
    api_key_env: name of the env var holding the key (default CODE_CLEANER_LLM_API_KEY,
                 falling back to OPENAI_API_KEY). Local servers that need no key are fine.
    """

    name = 'openai-compatible'

    def __init__(self, model: Optional[str] = None, base_url: Optional[str] = None,
                 api_key_env: Optional[str] = None, temperature: float = 0.0, timeout: float = 120.0,
                 opener: Optional[Callable] = None):
        self.model = model or os.environ.get('CODE_CLEANER_LLM_MODEL') or 'gpt-4o-mini'
        self.base_url = (base_url or os.environ.get('CODE_CLEANER_LLM_BASE_URL') or 'https://api.openai.com/v1').rstrip('/')
        self.api_key_env = api_key_env
        self.temperature = temperature
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen     # injectable for tests

    def _key(self) -> Optional[str]:
        names = [self.api_key_env] if self.api_key_env else ['CODE_CLEANER_LLM_API_KEY', 'OPENAI_API_KEY']
        for n in names:
            v = os.environ.get(n)
            if v:
                return v
        return None

    def build_request(self, system: str, user: str) -> urllib.request.Request:
        body = json.dumps({'model': self.model, 'temperature': self.temperature,
                           'messages': [{'role': 'system', 'content': system},
                                        {'role': 'user', 'content': user}]}).encode('utf-8')
        headers = {'Content-Type': 'application/json'}
        key = self._key()
        if key:
            headers['Authorization'] = f"Bearer {key}"
        return urllib.request.Request(self.base_url + '/chat/completions', data=body, headers=headers, method='POST')

    def _http_error_message(self, e: urllib.error.HTTPError) -> str:
        """A short, readable error instead of the provider's raw JSON body."""
        names = [self.api_key_env] if self.api_key_env else ['CODE_CLEANER_LLM_API_KEY', 'OPENAI_API_KEY']
        env_hint = ' or '.join(names)
        detail = ''
        try:
            body = json.loads(e.read().decode('utf-8', 'replace'))
            err = body.get('error', body) if isinstance(body, dict) else {}
            if isinstance(err, dict) and isinstance(err.get('message'), str):
                detail = ' '.join(err['message'].split())
            elif isinstance(err, str):
                detail = ' '.join(err.split())
        except (ValueError, OSError, AttributeError):
            detail = ''
        if len(detail) > 200:
            detail = detail[:200].rstrip() + '...'
        if e.code in (401, 403):
            if not self._key():
                msg = f"LLM authentication failed (HTTP {e.code}): no API key was sent; set {env_hint}"
            else:
                msg = f"LLM authentication failed (HTTP {e.code}): the API key in {env_hint} was rejected"
        elif e.code == 404:
            msg = f"LLM endpoint or model not found (HTTP 404): check --base-url and --model ({self.model})"
        elif e.code == 429:
            msg = "LLM rate limit or quota exceeded (HTTP 429); try again later"
        else:
            msg = f"LLM request failed (HTTP {e.code})"
        if e.code in (401, 403):
            return msg
        return msg + (f" ({detail})" if detail else '')

    def complete(self, system: str, user: str) -> str:
        req = self.build_request(system, user)
        try:
            with self._opener(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            raise ProviderError(self._http_error_message(e)) from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise ProviderError(f"LLM request failed: {e}") from None
        try:
            return data['choices'][0]['message']['content']
        except (KeyError, IndexError, TypeError):
            raise ProviderError(f"Unexpected LLM response: {str(data)[:300]}") from None


class MockProvider(LLMProvider):
    """Deterministic offline provider.

    responses: optional list of strings returned in order (scripted tests).
    max_fixes_per_call: limit the rewrites per call (simulates a model that fixes a few things
    per round, so the loop takes several iterations).
    Otherwise applies RULES (regex rewrites keyed by rule_id) to the code in the prompt for the
    findings listed in the prompt - enough to demonstrate and test the loop end to end."""

    name = 'mock'

    # rule_id (or message fragment) -> list of (pattern, replacement)
    RULES = [
        ('Dangerous use of eval', [(r'\beval\(', 'ast.literal_eval(')]),
        ('taint-code-injection', [(r'\beval\(', 'ast.literal_eval(')]),
        ('os.system', [(r'os\.system\((.+)\)', r'subprocess.run(shlex.split(\1), check=True)')]),
        ('taint-command-injection', [(r'os\.system\((.+)\)', r'subprocess.run(shlex.split(\1), check=True)'),
                                     (r'shell=True', 'shell=False')]),
        ('shell=True', [(r'shell=True', 'shell=False')]),
        ('Unsafe YAML', [(r'yaml\.load\(([^,)]+)(?:,[^)]*)?\)', r'yaml.safe_load(\1)')]),
        ('Unsafe deserialization (pickle)', [(r'pickle\.loads?\(', 'json.loads(')]),
        ('Hardcoded', [(r'^(\s*)(\w*(?i:password|passwd|secret|token|api_key|apikey)\w*)\s*=\s*["\'][^"\']*["\']',
                        lambda m: f'{m.group(1)}{m.group(2)} = os.environ.get("{m.group(2).upper()}", "")')]),
        ('Bare \'except\'', [(r'except\s*:', 'except Exception:')]),
        ('ai-debugger', [(r'^\s*(?:breakpoint\(\)|(?:i?pdb)\.set_trace\(\))\s*\n', ''), (r'^\s*import (?:i?pdb)\s*\n', '')]),
        ('ai-debug-print', [(r'^\s*print\(f?["\'](?:debug|DEBUG|here)[^\n]*\)\s*\n', '')]),
        ('ai-todo-comment', [(r'\s*#\s*(?:TODO|FIXME|XXX|HACK)\b[^\n]*', '')]),
        ('SQL injection', [(r'(\w+)\.execute\(\s*f"([^"]*?)\'?\{(\w+)\}\'?([^"]*)"\s*\)', r'\1.execute("\2?\4", (\3,))'),
                           (r'(\w+)\.execute\(\s*"([^"]*?)\'?%s\'?([^"]*)"\s*%\s*(\w+)\s*\)', r'\1.execute("\2?\3", (\4,))')]),
        ('taint-sql-injection', [(r'(\w+)\.execute\(\s*f"([^"]*?)\'?\{(\w+)\}\'?([^"]*)"\s*\)', r'\1.execute("\2?\4", (\3,))')]),
    ]
    IMPORTS = {'ast.literal_eval(': 'import ast', 'shlex.split(': 'import shlex', 'subprocess.run(': 'import subprocess',
               'os.environ.get(': 'import os', 'json.loads(': 'import json'}

    def __init__(self, responses: Optional[Sequence[str]] = None, max_fixes_per_call: Optional[int] = None):
        self.responses = list(responses) if responses is not None else None
        self.max_fixes_per_call = max_fixes_per_call   # e.g. 2 = fix only the 2 most severe findings per call
        self.calls: List[Dict[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append({'system': system, 'user': user})
        if self.responses is not None:
            if not self.responses:
                raise ProviderError("MockProvider: no scripted responses left")
            return self.responses.pop(0)
        m = re.search(r"Findings \(JSON, most severe first\):\n```json\n(.*?)\n```", user, re.S)
        findings = json.loads(m.group(1)) if m else []
        code_m = re.search(r"File to fix:\n```[\w+#.-]*\n(.*)```\nRespond", user, re.S)
        code = code_m.group(1) if code_m else ''
        applied = 0
        used = set()
        for f in findings:                       # most severe first
            if self.max_fixes_per_call is not None and applied >= self.max_fixes_per_call:
                break
            keys = (f.get('rule_id') or '', f.get('message') or '')
            hit = False
            for idx, (key, subs) in enumerate(self.RULES):
                if idx in used or not any(key == k or key in k for k in keys):
                    continue
                for pat, rep in subs:
                    new = re.sub(pat, rep, code, flags=re.M)
                    if new != code:
                        code, hit = new, True
                used.add(idx)
            applied += hit
        lines = code.split('\n')
        header_end = 0
        while header_end < len(lines) and (lines[header_end].startswith(('#!', '"""', "'''", '# ')) or not lines[header_end].strip()):
            header_end += 1
        needed = [imp for frag, imp in self.IMPORTS.items() if frag in code and not re.search(rf'^{re.escape(imp)}\b', code, re.M)]
        if needed:
            lines[header_end:header_end] = needed
            code = '\n'.join(lines)
        return f"```\n{code}```"


# --------------------------------------------------------------------------
# Loop
# --------------------------------------------------------------------------

@dataclass
class FixIteration:
    iteration: int
    quality_score: float
    security_grade: str
    security_score: float
    issues: int
    blocking: int
    passed: bool
    feedback: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class FixResult:
    original_code: str
    final_code: str
    passed: bool
    stopped_reason: str
    iterations: List[FixIteration]
    best_iteration: int

    @property
    def score_history(self) -> List[float]:
        return [it.quality_score for it in self.iterations]

    @property
    def grade_history(self) -> List[str]:
        return [it.security_grade for it in self.iterations]

    def to_dict(self, include_code: bool = False) -> Dict[str, Any]:
        d = {'passed': self.passed, 'stopped_reason': self.stopped_reason, 'best_iteration': self.best_iteration,
             'score_history': self.score_history, 'grade_history': self.grade_history,
             'iterations': [asdict(it) for it in self.iterations]}
        if include_code:
            d['final_code'] = self.final_code
        return d


def _blocking(result: AnalysisResult, fail_on: Optional[IssueSeverity]) -> int:
    if fail_on is None:
        return 0
    lim = SEVERITY_ORDER[fail_on]
    return sum(1 for i in result.issues if SEVERITY_ORDER.get(i.severity, 9) <= lim)


def run_fix_loop(code: str, language: Union[Language, str], provider: LLMProvider,
                 cleaner: Optional[CodeCleaner] = None, max_iterations: int = 3, min_score: float = 90.0,
                 fail_on: Optional[str] = 'high', file_path: str = '',
                 feedback_min_severity: str = 'low',
                 on_iteration: Optional[Callable[[FixIteration], None]] = None) -> FixResult:
    """Iteratively ask `provider` to fix `code` until it passes or max_iterations rewrites are done.

    Pass = quality_score >= min_score and no findings at or above `fail_on` severity
    ('critical' | 'high' | 'medium' | 'low' | None). Iteration 0 is the original code.
    The returned final_code is the best version seen (pass first, then fewer blocking
    findings, then higher score), so a bad rewrite never makes things worse."""
    cleaner = cleaner or CodeCleaner()
    if isinstance(language, str):
        language = Language(language.lower())
    fail_sev = SEVERITY_NAMES.get(fail_on.lower()) if isinstance(fail_on, str) and fail_on.lower() != 'none' else None
    fb_sev = SEVERITY_NAMES.get(feedback_min_severity, IssueSeverity.LOW)

    def evaluate(src: str, n: int):
        r = cleaner.analyze(src, language, file_path)
        blocking = _blocking(r, fail_sev)
        ok = r.quality_score >= min_score and blocking == 0
        it = FixIteration(n, r.quality_score, r.security_grade, r.security_score, len(r.issues), blocking, ok,
                          feedback(r, fb_sev))
        if on_iteration:
            on_iteration(it)
        return r, it

    current = code
    result, it = evaluate(current, 0)
    iterations = [it]
    best = (it, current)

    def rank(x: FixIteration):
        return (x.passed, -x.blocking, x.quality_score)

    reason = 'passed' if it.passed else 'max_iterations'
    n = 0
    while not iterations[-1].passed and n < max_iterations:
        n += 1
        prompt = build_prompt(current, language, iterations[-1].feedback, n, result.quality_score, result.security_grade)
        try:
            reply = provider.complete(prompt['system'], prompt['user'])
        except Exception as e:
            reason = f"provider_error: {e}"
            break
        new_code = extract_code(reply)
        if new_code.strip() == current.strip():
            reason = 'no_change'
            break
        current = new_code
        result, it = evaluate(current, n)
        iterations.append(it)
        if rank(it) > rank(best[0]):
            best = (it, current)
        if it.passed:
            reason = 'passed'
    best_it, best_code = best
    return FixResult(original_code=code, final_code=best_code, passed=best_it.passed, stopped_reason=reason,
                     iterations=iterations, best_iteration=best_it.iteration)
