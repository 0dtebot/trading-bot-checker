# Trading Bot Checker: static safety scan for your own Python trading bot (https://0dtebot.com/trading-bot-checker).
# Copyright (c) 2026 0DTE Bot. MIT License (see LICENSE).
from __future__ import annotations
import argparse
import ast
import bisect
import io
import json
import os
import re
import sys
import tokenize
from typing import Callable, Dict, Iterable, List, Optional, Tuple
__version__ = '1.3.0'
LOW_CONF = 'Possible issue, check manually: '
CONFIDENCE_NOTE = 'A critical FAIL is reported only for a high-confidence pattern; weaker matches are reported as WARN (possible issue, check manually).'
NO_LIVE_NOTE = 'No live order code found; is this a backtester?'
NO_ORDER_NOTE = 'No order-sending code to a real broker was found (only data, alerts, simulated or stub brokers), so likely gaps are shown as possible issues.'
LIVE_CHECKS = {'broker-start', 'restart', 'client-ids', 'exit-confirm', 'phantom', 'flat-check', 'half-days', 'alerts', 'watchdog', 'kill', 'dry-run', 'overnight-reconcile', 'expiry-mgmt', 'assignment'}
NONLIVE_PATH_RE = re.compile('(?i)(^|/)(backtests?|backtesting|research|notebooks?|replays?|analysis|benchmarks?|infra|infrastructure|cdk|terraform|pulumi|docs?|examples?|samples?)(/|$)|(^|/)scripts/(aws|gcp|azure|deploy)(/|$)|(^|/|_)(backtest|backtesting|replay|research|analysis|shadow|simulat|notebook|walk_?forward)\\w*\\.py$|_bt\\.py$|\\.ipynb$')
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_EVIDENCE = 3
CHECKER_URL = 'https://0dtebot.com/guides/trading-bot-safety-checker'
DISCLAIMER = 'Quick scan: static pattern check, can miss things or flag false alarms.'
FOOTER = ['Fix it yourself with your AI: 0DTE Bot Repair Kit ($49) — https://0dtebot.com/trading-bot-repair-kit']
PASS, WARN, FAIL, UNKNOWN, NA = ('PASS', 'WARN', 'FAIL', 'UNKNOWN', 'N/A')
LABEL = {PASS: 'looks OK', WARN: 'check this', FAIL: 'likely gap', UNKNOWN: "couldn't verify, check manually", NA: 'does not apply to this bot'}
SEV_ORDER = {'critical': 0, 'high': 1, 'medium': 2}
STATUS_ORDER = {FAIL: 0, WARN: 1, UNKNOWN: 2, PASS: 3, NA: 4}
SEV_WEIGHT = {'critical': 3, 'high': 2, 'medium': 1}
STATUS_CREDIT = {PASS: 1.0, WARN: 0.5, UNKNOWN: 0.5, FAIL: 0.0}
CHECKS = [('broker-start', 1, 'Broker failure at startup stops the bot', 'critical', 'A bot that keeps running without a working broker looks alive, but every exit it tries is skipped.', ''), ('restart', 3, 'Restarts reconcile with the broker', 'critical', 'A bot that restarts mid-trade with an empty memory stops managing the position it still holds.', ''), ('client-ids', 4, 'Unique client order IDs prevent duplicates', 'high', 'Without a client order ID, a retry or a restart after a crash can send the same order twice.', ''), ('exit-confirm', 5, 'Exits stay open until the broker confirms the fill', 'critical', 'An order the broker accepted is not an order that filled; marking it closed early can leave a position open.', ''), ('backoff', 7, 'Retries back off instead of storming', 'high', 'Tight retry loops after one error can get the account throttled (HTTP 429) right when an exit must go through.', ''), ('phantom', 10, 'Empty position reads never close a position', 'critical', 'A failed or empty positions read is not proof you are flat; treating it as flat stops position management.', ''), ('flat-check', 12, 'An independent "am I flat?" check before the close', 'critical', "If the bot's records say flat but the broker still holds a 0DTE position, nothing else will notice in time.", ''), ('half-days', 14, 'Half days (1:00 PM ET close) are handled', 'critical', 'A hard-coded 3:45 PM exit is still holding on a half day, when the market closes at 1:00 PM ET.', ''), ('calendar-end', 15, 'A calendar that runs out is an error', 'high', 'A hand-typed holiday list or calendar file that ends on Dec 31 makes the bot guess on the first day of January.', ''), ('clock', 17, 'Clock, time zone and DST are right', 'high', 'Market-time math done in naive server time shifts the whole schedule by an hour after a DST change.', ''), ('watchdog', 19, 'A watchdog runs outside the bot', 'high', 'A bot frozen inside a network call does not crash, so nothing restarts it and nothing alerts.', ''), ('alerts', 20, 'Alerts reach a person', 'critical', '"EXIT FAILED" in a log file at 3:50 PM helps nobody; alerts must reach a phone or chat within minutes.', ''), ('disk', 21, 'Disk space is watched', 'medium', 'Unrotated logs fill the disk; logging stops first, then the bot cannot save its state.', ''), ('secrets', 22, 'No secrets in the logs', 'medium', 'Keys in source files or log lines get shared by accident (git pushes, pasted logs, error dumps).', ''), ('config', 23, 'The running settings are the tested settings', 'medium', 'A setting changed while debugging and never changed back runs for weeks unnoticed.', ''), ('kill', 24, 'A daily loss limit and a kill switch', 'high', 'A bug that re-enters after every exit keeps going until a person notices, unless something blocks entries.', ''), ('dry-run', 25, 'New versions start in dry-run mode', 'medium', 'A new version that goes straight to real orders turns its first simple bug into a real trade.', ''), ('mock-tests', 26, 'Mock-broker tests cover these failures', 'high', 'These failures are rare, so without tests the first time the code meets one is with real money.', ''), ('swallowed-errors', 0, 'Errors are never swallowed silently', 'high', 'A bare `except: pass` hides the one error that mattered, such as a failed exit or a failed positions read.', ''), ('expiry-mgmt', 0, 'Options are closed or rolled before expiration day', 'high', "A multi-day option left to expire can be exercised, assigned or expire worthless outside the bot's plan.", ''), ('assignment', 0, 'Early assignment is detected', 'high', 'A short option can be assigned early (often the day before an ex-dividend date); shares appear in the account and a bot that only looks at options never notices.', ''), ('adjusted-contracts', 0, 'Adjusted contracts after splits are recognised', 'medium', 'After a split or special dividend, contracts get a new symbol and a non-standard deliverable; a fixed x100 multiplier then gives wrong sizes and P&L.', ''), ('overnight-reconcile', 0, 'Overnight positions are reconciled each morning', 'high', "A position held overnight can change while the bot is not watching (assignment, a manual close, a broker adjustment); trading on yesterday's state is trading blind.", '')]
CHECK_META = {c[0]: c for c in CHECKS}
FAIL_PRECISION_MIN = 0.9
CHECK_CONFIDENCE = {'broker-start': (0.5, 2, False), 'restart': (1.0, 2, False), 'exit-confirm': (0.43, 7, False), 'half-days': (0.83, 6, False), 'flat-check': (0.76, 21, False), 'phantom': (0.14, 14, False), 'swallowed-errors': (0.38, 26, False), 'alerts': (0.93, 14, True), 'calendar-end': (0.29, 17, False), 'backoff': (0.0, 2, False), 'clock': (0.67, 3, False)}
ABSENCE_CHECKS = {'watchdog', 'config', 'disk', 'kill', 'dry-run', 'mock-tests', 'expiry-mgmt', 'overnight-reconcile', 'assignment'}
OPTIONS_KINDS = ('options_same_day', 'options_multi_day')
NON_OPTIONS_NOTE = 'This checker is built for options trading bots; results for other bots are limited.'

def gate(cid: str, status: str, evidence: List[dict], note: str, kind: str, order_gate: str='') -> Tuple[str, str, bool]:
    if status != FAIL:
        return (status, note, False)
    why = ''
    if order_gate:
        why = order_gate
    elif kind not in OPTIONS_KINDS:
        why = 'not an options bot, so findings are shown as possible issues'
    elif cid in CHECK_CONFIDENCE:
        if not CHECK_CONFIDENCE[cid][2]:
            why = "this check's measured FAIL precision is below %d%%" % int(FAIL_PRECISION_MIN * 100)
    elif cid in ABSENCE_CHECKS or not any((e.get('line') for e in evidence)):
        why = 'nothing was found rather than something wrong (absence-only finding)'
    if not why:
        return (FAIL, note, False)
    return (WARN, LOW_CONF + (note[0].lower() + note[1:] if note else '') + ' (%s)' % why, True)
PROBLEM = {'broker-start': 'A broker failure at startup does not stop the bot', 'restart': 'Restart does not reconcile with the broker', 'client-ids': 'Orders have no unique client order ID (duplicates possible)', 'exit-confirm': 'Exit is marked done before the broker confirms the fill', 'backoff': 'Retries do not back off (request storms)', 'phantom': 'An empty or failed position read can close a position', 'flat-check': 'No independent "am I flat?" check before the close', 'half-days': 'Half days (1:00 PM ET close) are not handled', 'calendar-end': 'A calendar that runs out is not treated as an error', 'clock': 'Clock, time zone or DST handling is wrong', 'watchdog': 'No watchdog runs outside the bot', 'alerts': 'Alerts do not reach a person', 'disk': 'Disk space is not watched', 'secrets': 'Secrets can end up in code or logs', 'config': 'The running settings are not tied to the tested settings', 'kill': 'No daily loss limit or kill switch', 'dry-run': 'New versions do not start in dry-run mode', 'mock-tests': 'No mock-broker tests for these failures', 'swallowed-errors': 'Errors are swallowed silently', 'expiry-mgmt': 'Options are not closed or rolled before expiration day', 'assignment': 'Early assignment is not detected', 'adjusted-contracts': 'Adjusted contracts after splits are not recognised', 'overnight-reconcile': 'Overnight positions are not reconciled each morning'}
SCOPE = {'half-days': 'same-day', 'flat-check': 'same-day', 'expiry-mgmt': 'multi-day-options', 'adjusted-contracts': 'multi-day-options', 'overnight-reconcile': 'multi-day', 'assignment': 'short-options'}
MANUAL = [('auth', 2, 'Expired credentials raise their own alert', 'high'), ('status-unknown', 6, 'Unknown order status is never guessed', 'high'), ('partial', 8, 'Partial fills are handled', 'high'), ('escalate', 9, 'Unfilled exits are re-priced until they fill', 'high'), ('manual', 11, 'Manual trades cannot confuse the bot', 'medium'), ('no-auto-close', 13, 'Never counts on the broker to close positions', 'critical'), ('stale-data', 16, 'Stale data is an error, not "no signal"', 'high'), ('empty-rows', 18, 'Empty data files are caught the same day', 'medium')]
BROKER_PATTERNS = {'alpaca': '^(alpaca|alpaca_trade_api)\\b', 'ibkr': '^(ib_insync|ib_async|ibapi)\\b', 'tradier': '^tradier', 'schwab': '^(schwab|schwabdev)\\b', 'webull': '^(webull|webullsdk\\w*)\\b', 'tastytrade': '^(tastytrade|tastyworks)\\b', 'tradestation': '^tradestation'}
BROKER_URLS = {'alpaca': 'alpaca\\.markets', 'tradier': 'api\\.tradier\\.com|sandbox\\.tradier\\.com', 'schwab': 'api\\.schwabapi\\.com', 'webull': 'webull\\.com', 'tastytrade': 'api\\.tastytrade\\.com|api\\.tastyworks\\.com', 'tradestation': 'api\\.tradestation\\.com'}
BROKER_FIX = {'client-ids': {'alpaca': '', 'ibkr': '', 'tradier': '', 'webull': '', '_other': ''}, 'exit-confirm': {'alpaca': '', 'ibkr': ''}, 'half-days': {'alpaca': '', 'tradier': '', 'ibkr': ''}, 'backoff': {'ibkr': ''}}
SKIP_DIRS = {'venv', '.venv', 'env', '.env', 'virtualenv', '.virtualenv', '.git', '.hg', '.svn', 'node_modules', 'site-packages', 'dist-packages', '__pycache__', '.tox', '.nox', '.mypy_cache', '.pytest_cache', '.ruff_cache', '.idea', '.vscode', '.eggs', 'build', 'dist', '__macosx'}
TEST_DIRS = {'tests', 'test', 'testing'}
AUX_EXT = {'.service', '.timer', '.conf', '.cfg', '.ini', '.toml', '.yaml', '.yml', '.sh', '.bat', '.ps1'}
AUX_NAMES = {'dockerfile', 'crontab', 'procfile', 'docker-compose.yml', 'docker-compose.yaml', 'logrotate'}
SELF_NAMES = {'bot_doctor.py', 'core.py'}

def _norm(path: str) -> str:
    p = path.replace('\\', '/')
    while p.startswith('./'):
        p = p[2:]
    return p.lstrip('/')

def classify(path: str, venv_prefixes: Iterable[str]=()) -> str:
    p = _norm(path)
    parts = p.split('/')
    low = [x.lower() for x in parts]
    if any((x in SKIP_DIRS or x.endswith('.egg-info') for x in low[:-1])):
        return 'ignore'
    if any((re.fullmatch('python\\d(\\.\\d+)?', x) for x in low[:-1])) and 'lib' in low:
        return 'ignore'
    for pre in venv_prefixes:
        if pre and p.startswith(pre):
            return 'ignore'
    name = low[-1]
    if name in SELF_NAMES:
        return 'ignore'
    ext = os.path.splitext(name)[1]
    if ext == '.py':
        if any((x in TEST_DIRS for x in low[:-1])) or name.startswith('test_') or name.endswith('_test.py') or (name == 'conftest.py'):
            return 'test'
        return 'source'
    if ext in AUX_EXT or name in AUX_NAMES or 'logrotate' in p.lower():
        return 'aux'
    return 'ignore'
_SECRET_VALUE = re.compile('(?i)((?:api_?key|secret|token|password|passwd|access_?key|key_?id|apikey|auth)\\w*[\'\\"]?\\s*[:=]\\s*[rbuf]*[\'\\"])([^\'\\"\\s]{6,})([\'\\"])')

def redact(s: str) -> str:
    s = _SECRET_VALUE.sub(lambda m: m.group(1) + '***' + m.group(3), s)
    s = re.sub('\\b(AKIA|PK|AK)[A-Z0-9]{14,}\\b', '\\1***', s)
    return s

class SourceFile:

    def __init__(self, rel: str, text: str):
        self.rel = rel
        self.text = text
        self.lines = text.splitlines()
        self.tree: Optional[ast.AST] = None
        self.error: Optional[str] = None
        try:
            self.tree = ast.parse(text)
        except (SyntaxError, ValueError) as e:
            self.error = '%s (line %s)' % (e.__class__.__name__, getattr(e, 'lineno', '?'))
        self.code = self._strip(text)
        self._starts = [0]
        for m in re.finditer('\n', self.code):
            self._starts.append(m.end())

    def _strip(self, text: str) -> str:
        lines = [list(x) for x in text.split('\n')]

        def blank(sl, sc, el, ec):
            for ln in range(sl, el + 1):
                if ln - 1 >= len(lines):
                    break
                row = lines[ln - 1]
                a = sc if ln == sl else 0
                b = ec if ln == el else len(row)
                for i in range(max(0, a), min(len(row), b)):
                    if row[i] not in '\r':
                        row[i] = ' '
        try:
            for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                if tok.type == tokenize.COMMENT:
                    blank(tok.start[0], tok.start[1], tok.end[0], tok.end[1])
        except (tokenize.TokenError, IndentationError, SyntaxError):
            for i, row in enumerate(lines):
                if ''.join(row).lstrip().startswith('#'):
                    lines[i] = [' '] * len(row)
        if self.tree is not None:
            for node in ast.walk(self.tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                    first = node.body[0]
                    if isinstance(first, ast.Expr) and isinstance(getattr(first, 'value', None), ast.Constant) and isinstance(first.value.value, str) and getattr(first, 'end_lineno', None):
                        blank(first.lineno, self._char_col(first.lineno, first.col_offset), first.end_lineno, self._char_col(first.end_lineno, first.end_col_offset))
        return '\n'.join((''.join(r) for r in lines))

    def _char_col(self, lineno: int, byte_col: int) -> int:
        if lineno - 1 >= len(self.lines):
            return byte_col
        return len(self.lines[lineno - 1].encode('utf-8')[:byte_col].decode('utf-8', 'ignore'))

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._starts, offset)

    def snippet(self, lineno: int) -> str:
        s = self.lines[lineno - 1].strip() if 0 < lineno <= len(self.lines) else ''
        s = redact(s)
        return s if len(s) <= 120 else s[:117] + '...'

    def ev(self, lineno: int, note: str='') -> dict:
        d = {'file': self.rel, 'line': lineno, 'snippet': self.snippet(lineno)}
        if note:
            d['note'] = note
        return d

def call_name(node: ast.AST) -> str:
    f = getattr(node, 'func', None)
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ''

def dotted(expr: ast.AST) -> str:
    parts = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name):
        parts.append(expr.id)
    elif isinstance(expr, ast.Call):
        parts.append(dotted(expr.func) + '()')
    return '.'.join(reversed(parts))

def target_name(expr: ast.AST) -> str:
    if isinstance(expr, ast.Subscript):
        return target_name(expr.value)
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Name):
        return expr.id
    return ''

def names_in(node: ast.AST) -> Iterable[str]:
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            yield n.value

def is_empty_literal(v: Optional[ast.AST]) -> bool:
    if v is None:
        return True
    if isinstance(v, ast.Constant):
        return v.value in (None, 0, 0.0, '', False) or v.value is None
    if isinstance(v, (ast.List, ast.Tuple, ast.Set)):
        return all((is_empty_literal(e) for e in v.elts))
    if isinstance(v, ast.Dict):
        return not v.keys
    if isinstance(v, ast.Call) and (not v.args) and (not v.keywords):
        return call_name(v) in ('list', 'dict', 'DataFrame', 'set', 'tuple')
    return False

def handler_exits(h: ast.ExceptHandler) -> bool:
    for n in ast.walk(h):
        if isinstance(n, ast.Raise):
            return True
        if isinstance(n, ast.Call):
            d = dotted(n.func)
            if d in ('sys.exit', 'exit', 'quit', 'os._exit', 'os.abort') or call_name(n) in ('fatal', 'die', 'abort'):
                return True
    return False

def handler_is_silent(h: ast.ExceptHandler) -> bool:
    body = [s for s in h.body if not (isinstance(s, ast.Expr) and isinstance(getattr(s, 'value', None), ast.Constant))]
    if not body:
        return True
    if len(body) == 1:
        s = body[0]
        if isinstance(s, (ast.Pass, ast.Continue)):
            return True
    return False

def broad_handler(h: ast.ExceptHandler) -> bool:
    if h.type is None:
        return True
    names = [h.type] if not isinstance(h.type, ast.Tuple) else list(h.type.elts)
    return any((dotted(n) in ('Exception', 'BaseException') for n in names))
SUBMIT_RE = re.compile('(?i)^(submit|place|send|create|new|post|replace)_?(an_)?(market_|limit_|option_|stock_|bracket_)?order(s)?$|^placeorder$|^order_send$|^(buy|sell)_option$|^place_trade$|^(place|submit|send)_(limit|market|stop|bracket|oco)$|^(buy|sell)_to_(open|close)$|^(limit|market)_(buy|sell)$|^(buy|sell)_(limit|market)$')
POSREAD_RE = re.compile('(?i)^(get|list|fetch|read|load|query|refresh|sync)_?(all_|open_|broker_|current_)?positions?$|^positions$|^reqpositions$|^portfolio$|^get_portfolio$')
CLOSED_STR_RE = re.compile('(?i)^(closed|flat|exited|done|complete|completed)$')
POSNAME_RE = re.compile('(?i)pos(ition)?s?\\b|pos_|position|holding')

def is_nonlive(rel: str) -> bool:
    return bool(NONLIVE_PATH_RE.search(rel))
SIM_CLASS_RE = re.compile('^(Sim|Simulated|Simulation|Fake|Mock|Dummy|Stub|Backtest|Replay|Null|Noop|SIM|FAKE|MOCK)(?=[A-Z_0-9]|$)|^\\w*(Sim|Simulated|Fake|Mock|Dummy|Stub|Backtest)(Broker|Venue|Client|Exchange|Executor|Account)$')
SIM_FILE_RE = re.compile('(?i)(^|/)(sim|simulator|simulated|fake|mock|dummy|stub)(_(broker|venue|client|exchange|executor|account|fills?))?\\.py$|(^|/)(fake|mock|sim)_?brokers?/')

def _is_stub_body(fn: ast.AST) -> bool:
    body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    if not body:
        return True
    for s in body:
        if isinstance(s, ast.Pass) or (isinstance(s, ast.Return) and (s.value is None or (isinstance(s.value, ast.Constant) and s.value.value is None))):
            continue
        if isinstance(s, ast.Raise) and s.exc is not None and ('NotImplementedError' in ' '.join(names_in(s.exc))):
            continue
        return False
    return True

def _class_is_stub(cls: ast.ClassDef) -> bool:
    for fn in cls.body:
        if isinstance(fn, ast.FunctionDef) and fn.name == '__init__':
            return any((isinstance(s, ast.Raise) and s.exc is not None and ('NotImplementedError' in ' '.join(names_in(s.exc))) for s in fn.body))
    return False

class Ctx:

    def __init__(self, sources: List[SourceFile], tests: List[SourceFile], aux: List[SourceFile]):
        live = [sf for sf in sources if not is_nonlive(sf.rel)]
        self.all_sources = sources
        self.sources = live if live else sources
        self.nonlive_skipped = len(sources) - len(live) if live else 0
        self.tests = tests
        self.aux = aux
        self.imports = set()
        for sf in self.sources:
            if sf.tree is None:
                for m in re.finditer('(?m)^\\s*(?:from|import)\\s+([\\w\\.]+)', sf.code):
                    self.imports.add(m.group(1))
                continue
            for n in ast.walk(sf.tree):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        self.imports.add(a.name)
                elif isinstance(n, ast.ImportFrom) and n.module:
                    self.imports.add(n.module)
        self.brokers = sorted(self._brokers())
        self.submit_calls = [(sf, n) for sf, n in self.calls() if SUBMIT_RE.match(call_name(n))]
        self.posread_calls = [(sf, n) for sf, n in self.calls() if POSREAD_RE.match(call_name(n))]
        self.order_text = self.grep('(?i)/orders\\b|\\bplace_?order|submit_?order')
        self.has_orders = bool(self.submit_calls) or bool(self.order_text)
        self._spans()
        self._stub_names = self._sim_or_stub_defs()
        self.live_orders = self._live_orders()
        self.no_live_orders = bool(self.brokers) and (not self.live_orders)
        self.no_order_code = not self.brokers and bool(self.sources) and (not self._real_order_code())
        self.order_gate = 'no real order-sending code was found, so this is shown as a possible issue' if self.no_live_orders or self.no_order_code else ''
        self._profile()

    def _spans(self):
        self.spans: Dict[str, List[tuple]] = {}
        self.refs: Dict[str, List[Tuple[str, int]]] = {}
        self.class_spans: Dict[str, List[Tuple[str, int, int]]] = {}
        for sf in self.sources:
            if sf.tree is None:
                continue
            sp = []
            for n in ast.walk(sf.tree):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    end = getattr(n, 'end_lineno', n.lineno) or n.lineno
                    kind = 'class' if isinstance(n, ast.ClassDef) else 'def'
                    sp.append((n.lineno, end, n.name, kind))
                    if kind == 'class':
                        self.class_spans.setdefault(n.name, []).append((sf.rel, n.lineno, end))
                elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                    self.refs.setdefault(n.id, []).append((sf.rel, n.lineno))
                elif isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load):
                    self.refs.setdefault(n.attr, []).append((sf.rel, n.lineno))
                elif isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch('\\w+', n.value):
                    self.refs.setdefault(n.value, []).append((sf.rel, n.lineno))
            self.spans[sf.rel] = sp

    def _chain(self, rel: str, line: int) -> List[tuple]:
        return sorted([s for s in self.spans.get(rel, []) if s[0] <= line <= s[1]], key=lambda s: (s[0], -s[1]))

    def enclosing_fn(self, rel: str, line: int) -> Optional[tuple]:
        fns = [s for s in self._chain(rel, line) if s[3] == 'def']
        return fns[-1] if fns else None

    def _class_alive(self, name: str, depth: int) -> bool:
        if depth <= 0:
            return True
        own = self.class_spans.get(name, [])
        for r, ln in self.refs.get(name, []):
            if any((r == o[0] and o[1] <= ln <= o[2] for o in own)):
                continue
            if self.reachable_line(r, ln, depth - 1):
                return True
        return False

    def reachable_line(self, rel: str, line: int, depth: int=4) -> bool:
        for s in self._chain(rel, line):
            if s[3] == 'class' and (not self._class_alive(s[2], depth)):
                return False
        return True

    def _sim_or_stub_defs(self) -> set:
        real, fake = (set(), set())
        for sf in self.sources:
            if sf.tree is None:
                continue
            for cls in [n for n in ast.walk(sf.tree) if isinstance(n, ast.ClassDef)]:
                sim_cls = bool(SIM_CLASS_RE.search(cls.name)) or _class_is_stub(cls) or any((dotted(b) in ('Protocol', 'typing.Protocol', 'ABC', 'abc.ABC') for b in cls.bases))
                for fn in cls.body:
                    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and (SUBMIT_RE.match(fn.name) or re.match('(?i)^(submit|place_\\w+)$', fn.name)):
                        (fake if sim_cls or _is_stub_body(fn) else real).add(fn.name)
        return fake - real

    def _in_sim_class(self, rel: str, line: int) -> bool:
        return any((s[3] == 'class' and SIM_CLASS_RE.search(s[2]) for s in self._chain(rel, line)))

    def _live_orders(self) -> bool:
        for sf, n in self.submit_calls:
            if call_name(n) in self._stub_names or self._in_sim_class(sf.rel, n.lineno) or SIM_FILE_RE.search(sf.rel):
                continue
            if self.reachable_line(sf.rel, n.lineno):
                return True
        for e in self.order_text:
            if e['snippet'].lstrip().startswith(('def ', 'async def ')):
                continue
            if self._in_sim_class(e['file'], e['line']) or SIM_FILE_RE.search(e['file']):
                continue
            if any((re.search('\\b%s\\b' % re.escape(nm), e['snippet']) for nm in self._stub_names)) and (not re.search('(?i)/orders\\b', e['snippet'])):
                continue
            sf = next((s for s in self.sources if s.rel == e['file']), None)
            if sf is None or sf.tree is None or self.reachable_line(e['file'], e['line']):
                return True
        return False

    def _real_order_code(self) -> bool:
        for sf, n in self.submit_calls:
            if not (call_name(n) in self._stub_names or self._in_sim_class(sf.rel, n.lineno) or SIM_FILE_RE.search(sf.rel)):
                return True
        return any((not (e['snippet'].lstrip().startswith(('def ', 'async def ')) or self._in_sim_class(e['file'], e['line']) or SIM_FILE_RE.search(e['file'])) for e in self.order_text))

    def _profile(self):
        self.options_ev = self.grep('(?i)\\boptions?_?(chain|contract|order|symbol|quote|leg)|\\bstrike\\b|\\bexpir(y|ation|ations)\\b|\\boccs?_?symbol|\\bOCC\\b|OptionContract|right\\s*=\\s*[\'\\"][CP][\'\\"]|secType\\s*=\\s*[\'\\"](OPT|FOP)[\'\\"]|[\'\\"][A-Z]{1,6}\\d{6}[CP]\\d{8}[\'\\"]|\\bput_?call\\b|\\bcall_or_put\\b|\\bdte\\b')
        self.zero_dte_ev = self.grep('(?i)\\b0\\s*_?dte\\b|zero_?dte|same_?day_?expir|\\bdte\\s*(==|<=)\\s*0\\b|days_?to_?exp\\w*\\s*(==|<=)\\s*0\\b|SPXW|same_?day|\\bexpir\\w*\\s*(<=|==)\\s*(today|date\\.today\\(\\)|now\\.date\\(\\))\\b(?!\\s*[-+])|\\bexp(iry|iration)?(_date)?\\s*(==|=)\\s*(today\\b|date\\.today\\(\\)|now\\.date\\(\\)|\\w*\\.today\\(\\))(?!\\s*[-+])', files=self.sources + self.aux)
        self.zero_dte_ev += self.grep('(?i)\\b(today|now)\\(\\)(\\.date\\(\\))?\\.strftime\\(\\s*[\'\\"]%y%m%d[\'\\"]')
        self.zero_dte_ev += self.grep('(?i)\\bexp(iry|iration)?(_date)?\\s*(==|=)\\s*\\w*(\\.today\\(\\))?\\s*\\+\\s*timedelta\\(\\s*(days\\s*=\\s*)?0\\s*\\)')
        self.multi_day_ev = self.grep('(?i)\\b(min|max|target|entry)_?dte\\b|\\bdte\\s*(>=|>)\\s*[1-9]|\\b(days_?to_?exp\\w*)\\s*(>=|>)\\s*[1-9]|\\b[1-9]\\d*\\s*-?\\s*dte\\b|\\bweekly|\\bmonthly|\\bleaps?\\b|\\broll(_?(over|out|position|option))?\\b|\\bswing\\b|overnight|hold_?days|holding_?period')
        self.short_ev = self.grep('(?i)sell_?to_?open|\\bsto\\b|short_?(put|call|option|leg|strike)s?|credit_?spread|iron_?(condor|fly|butterfly)|\\bnaked\\b|covered_?call|cash_?secured|\\bwheel\\b|\\bstrangle|\\bstraddle|position_?intent\\s*=\\s*\\S*SELL_TO_OPEN')
        self.flatten_ev = [e for e in self.grep_names('(?i)flatten|eod|end_?of_?day|close_?all|exit_?deadline|session_?close|market_?close|force_?exit|time_?exit')]
        strong_0dte = [e for e in self.zero_dte_ev if not re.search('(?i)\\b(dte|days_?to_?exp\\w*)\\s*(==|<=)\\s*0\\b|same_?day(?!_?expir)', e['snippet']) or re.search('(?i)\\b0\\s*_?dte\\b|zero_?dte|SPXW', e['snippet'])]
        self.strong_multi_ev = self.grep('(?i)\\b(min|max|target|entry)_?dte\\s*(?::\\s*\\w+\\s*)?[:=]\\s*([7-9]|[1-9]\\d+)\\b|\\b([7-9]|[1-9]\\d)\\s*(-|–|to)\\s*\\d{2,3}\\s*_?dte\\b|\\bdte\\s*(>=|>)\\s*([7-9]|[1-9]\\d+)\\b|\\bwheel\\b|covered_?call|cash_?secured|\\bleaps?\\b')
        self.is_0dte = bool(strong_0dte) or (bool(self.zero_dte_ev) and (not self.strong_multi_ev))
        self.is_options = bool(self.options_ev) or bool(self.zero_dte_ev)
        self.eod_exit_ev = _eod_exit_actions(self)
        if self.is_options and (not self.multi_day_ev) and self.eod_exit_ev:
            self.is_0dte = True
        self.is_multi_day = bool(self.multi_day_ev) or (self.is_options and (not self.is_0dte))
        self.has_short_options = self.is_options and bool(self.short_ev)
        self.bot_kind, self.bot_kind_ev = _bot_kind(self)
        if self.bot_kind in ('stock', 'crypto'):
            self.is_options = self.is_0dte = self.has_short_options = False
            self.is_multi_day = bool(self.multi_day_ev)
        elif self.bot_kind.startswith('options'):
            self.is_options = True
            self.is_0dte = self.bot_kind == 'options_same_day'
            self.is_multi_day = bool(self.multi_day_ev) or not self.is_0dte
            self.has_short_options = bool(self.short_ev)

    def profile(self) -> dict:
        return {'options': self.is_options, 'same_day_expiry': self.is_0dte, 'multi_day': self.is_multi_day, 'short_options': self.has_short_options, 'end_of_day_flatten': bool(self.flatten_ev), 'end_of_day_exit_action': bool(self.eod_exit_ev), 'bot_kind': self.bot_kind}

    def not_applicable(self, cid: str) -> str:
        scope = SCOPE.get(cid)
        if scope == 'same-day':
            if cid == 'half-days' and self.bot_kind == 'stock' and self.eod_exit_ev:
                return ''
            if self.bot_kind in ('stock', 'crypto'):
                return 'No options trading detected (%s bot), so the same-day-expiry exit checks do not apply.' % self.bot_kind
            if self.is_options and self.strong_multi_ev and (not self.is_0dte):
                return 'Multi-day options detected (DTE window, wheel or similar; expiry is not today), so the same-day exit checks do not apply.'
            if self.bot_kind == 'options_same_day' or self.is_0dte:
                return ''
            if self.bot_kind == 'unknown' and (self.eod_exit_ev or d_half_days_hard(self)) and (not self.is_options):
                return ''
            return 'No same-day-expiry (0DTE) evidence (expiry == today, 0DTE strings or a same-day option symbol) and no end-of-day exit action detected.'
        if scope == 'options' and (not self.is_options):
            return 'No options trading detected.'
        if scope == 'multi-day-options':
            if not self.is_options:
                return 'No options trading detected.'
            if self.is_0dte and (not self.multi_day_ev):
                return 'Only same-day-expiry (0DTE) options detected; they never reach a later expiration day.'
        if scope == 'multi-day' and (not self.multi_day_ev):
            if self.is_0dte:
                return 'Only same-day (0DTE) trading detected; nothing is held overnight.'
            if self.flatten_ev and (not self.is_options):
                return 'The bot flattens at the end of each day; nothing is held overnight.'
        if scope == 'short-options':
            if not self.is_options:
                return 'No options trading detected.'
            if self.is_0dte and (not self.multi_day_ev):
                return 'Only same-day-expiry (0DTE) options detected; early assignment is a multi-day risk.'
            if not self.has_short_options:
                return 'No short-option code recognised (if you sell options, check this manually).'
        return ''

    def _brokers(self):
        found = set()
        for name, pat in BROKER_PATTERNS.items():
            if any((re.match(pat, i) for i in self.imports)):
                found.add(name)
        for name, pat in BROKER_URLS.items():
            if self.grep(pat):
                found.add(name)
        return found

    def nodes(self, files: Optional[List[SourceFile]]=None):
        for sf in self.sources if files is None else files:
            if sf.tree is not None:
                for n in ast.walk(sf.tree):
                    yield (sf, n)

    def calls(self):
        for sf, n in self.nodes():
            if isinstance(n, ast.Call):
                yield (sf, n)

    def funcs(self):
        for sf, n in self.nodes():
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield (sf, n)

    def grep(self, pattern: str, files: Optional[List[SourceFile]]=None, raw: bool=False, limit: int=50) -> List[dict]:
        rx = re.compile(pattern)
        out = []
        for sf in self.sources if files is None else files:
            for m in rx.finditer(sf.text if raw else sf.code):
                out.append(sf.ev(sf.line_of(m.start())))
                if len(out) >= limit:
                    return out
        return out

    def grep_names(self, pattern: str, limit: int=50) -> List[dict]:
        rx = re.compile(pattern)
        out = []
        for sf, n in self.nodes():
            name = None
            if isinstance(n, ast.Name):
                name = n.id
            elif isinstance(n, ast.Attribute):
                name = n.attr
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = n.name
            elif isinstance(n, ast.keyword):
                name = n.arg
            elif isinstance(n, ast.arg):
                name = n.arg
            if name and rx.search(name):
                out.append(sf.ev(getattr(n, 'lineno', 1) or 1))
                if len(out) >= limit:
                    break
        return out

    def file_names(self, pattern: str) -> List[dict]:
        rx = re.compile(pattern)
        return [{'file': sf.rel, 'line': 1, 'snippet': '(file name)'} for sf in self.sources + self.aux if rx.search(sf.rel.rsplit('/', 1)[-1])]
EOD_FN_RE = re.compile('(?i)flatten|(^|_)eod($|_)|end_?of_?(day|session)|close_?all|liquidat|force_?(exit|close)|exit_?all|time_?exit|close_?before|session_?end|close_?out_?day')
CLOSE_SEND_RE = re.compile('(?i)^(close_?(all_?)?(open_?)?positions?|close_?all\\w*|liquidate\\w*|flatten\\w*|(market_)?sell\\w*|exit_?(all|positions?)\\w*|cancel_?and_?close|close_?(option|contract|leg|spread|trade)s?)$')
EOD_TEST_RE = re.compile('(?i)eod|end_?of_?day|close_?time|exit_?(time|hh?mm|at)\\b|flat(ten)?_?(time|at|hh?mm)\\b|cutoff|deadline|(force|hard)_?(exit|close)|minutes_?(to|until|before)_?close')

def _is_send(c: ast.AST) -> bool:
    if not isinstance(c, ast.Call):
        return False
    nm = call_name(c)
    return bool(SUBMIT_RE.match(nm) or EXIT_SEND_RE.match(nm) or CLOSE_SEND_RE.match(nm))

def _close_like_test(t: ast.AST) -> bool:
    try:
        src = ast.unparse(t)
    except Exception:
        return False
    if EOD_TEST_RE.search(src):
        return True
    for rx in HARD_CLOSE_RES:
        for m in re.finditer(rx, src):
            if _close_like(int(m.group(1)), int(m.group(2)) if m.group(2) else 0):
                return True
    return False

def _eod_exit_actions(ctx: 'Ctx') -> List[dict]:
    out = []
    for sf, n in ctx.nodes():
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and EOD_FN_RE.search(n.name):
            if any((_is_send(c) for c in ast.walk(n))):
                out.append(sf.ev(n.lineno, 'end-of-day exit function sends orders'))
        elif isinstance(n, (ast.If, ast.While)) and _close_like_test(n.test):
            if any((_is_send(c) for s in n.body for c in ast.walk(s))):
                out.append(sf.ev(n.lineno, 'close-time branch sends an exit'))
        if len(out) >= 10:
            break
    return out
OPT_STRICT_RE = '\\bOption\\s*\\(\\s*[\'\\"\\w]|secType\\s*=\\s*[\'\\"](OPT|FOP)[\'\\"]|(?i:\\b(sell|buy)_?to_?(open|close)\\b)|(?i:\\bocc_?symbol|\\bto_occ|build_occ|make_occ|occ_?from|OptionLegRequest|GetOptionContractsRequest|AssetClass\\.US_OPTION|ContractType\\.(CALL|PUT)|[\'\\"]class[\'\\"]\\s*:\\s*[\'\\"](option|multileg)[\'\\"]|\\bSPXW\\b|\\b0\\s*_?dte\\b|zero_?dte|option_?contracts?\\s*\\(|iron_?condor|credit_?spread|debit_?spread|vertical_?spread|put_?spread|call_?spread|OptionOrder|option_?legs?\\b|(fut|future)s?_?options?|\\bFOP\\b|strike\\w*\\s*\\*\\s*1000\\b|/options/|\\bus_option\\b|\\bexpir\\w*\\s*=\\s*[\\w.()]*\\b(now|today|entry_time|trade_date|session_date)\\b[\\w.()]*\\.(strftime|isoformat)\\()|:08d\\}'
OPT_ORDER_CALL_RE = re.compile('(?i)^(place|submit|send|create|buy|sell|open|close)_?(an_)?options?_?(order|contract|trade|position|spread)s?$|^options?_?order$')
CRYPTO_IMPORT_RE = re.compile('(?i)^(ccxt|binance|pybit|kucoin|krakenex|coinbase|cbpro|hyperliquid|bitget|okx|gate_api|bitmex|bybit|pybitget|python_okx|mexc|alpaca\\.data\\.historical\\.crypto)\\b')
CRYPTO_TEXT_RE = '\\b(BTC|ETH|SOL|XRP|DOGE|BNB|ADA)[-/]?(USDT|USDC|USD|BUSD)\\b|\\b[A-Z]{2,6}USDT\\b|CryptoHistoricalDataClient|CryptoBarsRequest|(?i:\\bcrypto_?(client|bars|exchange)\\b)'

def _bot_kind(ctx: 'Ctx') -> Tuple[str, List[dict]]:
    opt = ctx.grep(OPT_STRICT_RE)
    for sf, n in ctx.calls():
        if OPT_ORDER_CALL_RE.match(call_name(n)):
            fn = ctx.enclosing_fn(sf.rel, n.lineno)
            if not (fn and OPT_ORDER_CALL_RE.match(fn[2])):
                opt.append(sf.ev(n.lineno, 'option order call'))
    opt += [e for e in ctx.zero_dte_ev if re.search('(?i)\\b0\\s*_?dte\\b|zero_?dte|SPXW|expir', e['snippet'])]
    for sf, n in ctx.nodes():
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult) and isinstance(n.right, ast.Constant) and (n.right.value == 100):
            nm = ' '.join((x for x in names_in(n.left) if re.match('^\\w+$', x)))
            if re.search('(?i)\\b\\w*(qty|quantity|contracts)\\w*\\b', nm) and re.search('(?i)price|premium|entry|exit|fill|mid|credit|debit|cost', nm):
                opt.append(sf.ev(n.lineno, 'x100 options contract multiplier'))
                break
    crypto = [{'file': '(imports)', 'line': 0, 'snippet': i} for i in sorted(ctx.imports) if CRYPTO_IMPORT_RE.match(i)]
    crypto += ctx.grep(CRYPTO_TEXT_RE, limit=5)
    if opt:
        raw0 = [e for e in ctx.grep('(?i)\\b0\\s?-?dte\\b|zero[-_ ]?dte|same[-_ ]day[-_ ]expir', raw=True, limit=10) if not re.search('(?i)drop|skip|exclud|avoid|\\bno\\b|\\bnot\\b|never|filter|instead|unlike|rather|except|ignore', e['snippet'])]
        if ctx.is_0dte and (not (ctx.strong_multi_ev and (not ctx.zero_dte_ev))):
            return ('options_same_day', _dedupe(opt)[:2] + (ctx.zero_dte_ev or ctx.eod_exit_ev)[:1])
        if (raw0 or ctx.eod_exit_ev) and (not ctx.strong_multi_ev):
            return ('options_same_day', _dedupe(opt)[:2] + (raw0 or ctx.eod_exit_ev)[:1])
        return ('options_multi_day', _dedupe(opt)[:2] + (ctx.strong_multi_ev or ctx.multi_day_ev)[:1])
    if crypto:
        return ('crypto', crypto[:3])
    if ctx.brokers or ctx.has_orders:
        return ('stock', ([{'file': '(imports)', 'line': 0, 'snippet': 'broker: ' + ', '.join(ctx.brokers)}] if ctx.brokers else []) + [sf.ev(n.lineno) for sf, n in ctx.submit_calls[:2]])
    return ('unknown', [])

def _dedupe(evs: List[dict]) -> List[dict]:
    seen, out = (set(), [])
    for e in evs:
        k = (e['file'], e['line'])
        if k not in seen:
            seen.add(k)
            out.append(e)
    return out

def result(status: str, evidence: Optional[List[dict]]=None, note: str='') -> Tuple[str, List[dict], str]:
    return (status, _dedupe(evidence or [])[:MAX_EVIDENCE], note)
CONNECT_RE = re.compile('(?i)(connect|login|(^|_)log_?in($|_)|authenticat|^auth$|get_client|create_client|make_client|init_?broker|make_broker|get_broker|create_broker|build_broker|start_broker|^tradingclient$|^rest$|^ib$|^client_from|^easy_client|^session$)')

def _parents(tree: ast.AST) -> Dict[int, ast.AST]:
    par = {}
    for p in ast.walk(tree):
        for ch in ast.iter_child_nodes(p):
            par[id(ch)] = p
    return par

def _retry_then_raise(try_node: ast.AST, par: Dict[int, ast.AST]) -> bool:
    node, in_loop = (try_node, False)
    while id(node) in par:
        node = par[id(node)]
        if isinstance(node, (ast.For, ast.While, ast.AsyncFor)):
            in_loop = True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not in_loop:
                return False
            for s in node.body:
                if isinstance(s, ast.Raise) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and (dotted(s.value.func) in ('sys.exit', 'exit', 'os._exit'))):
                    return True
            return False
    return False
NOT_CONNECT_RE = re.compile('(?i)callback|disconnect|^_?re_?connect|^(is|was|check)_?connected$|connection_?(lost|closed)|(error|exception|exc)$')
DB_MODULE_RE = re.compile('(?i)^(sqlite3|psycopg2?|pymysql|mysql|duckdb|redis|pymongo|sqlalchemy|aiosqlite|asyncpg|motor|lmdb|dbm|shelve|zmq|socket|websocket|websockets|paramiko|ftplib|smtplib)\\b')
LOUD_CALL_RE = re.compile('(?i)alert|notify|urgent|page_?(me|user)|pager|critical|escalat')

def _is_connect_call(n: ast.AST) -> bool:
    if not isinstance(n, ast.Call):
        return False
    name = call_name(n)
    if not CONNECT_RE.search(name) or NOT_CONNECT_RE.search(name):
        return False
    d = dotted(n.func)
    if name.lower() == 'session' and (name != 'Session' or '.' not in d or re.match('(?i)^(requests|httpx|aiohttp|urllib3?)\\b', d)):
        return False
    if AUX_CONNECT_RE.search(name):
        return False
    return not DB_MODULE_RE.match(d)
AUX_CONNECT_RE = re.compile('(?i)stream|loop_forever|quote|feed|market_?data|websocket|subscribe|smtp|mail|telegram|slack|discord|notif')
AUX_CONTEXT_RE = re.compile('(?i)notif|alert|e?mail|smtp|telegram|slack|discord|sms|push|stream|quote|feed|market_?data|websocket|(^|_)ws(_|$)|ticker|subscri|dashboard|chart|monitor_?ui|gui')

def _handler_is_loud(h: ast.ExceptHandler) -> bool:
    for n in ast.walk(h):
        if isinstance(n, ast.Call) and LOUD_CALL_RE.search(call_name(n)):
            return True
        if isinstance(n, ast.Assign) and h.name and isinstance(n.value, ast.Name) and (n.value.id == h.name):
            return True
        if isinstance(n, ast.Return) and n.value is not None and h.name and any((isinstance(x, ast.Name) and x.id == h.name for x in ast.walk(n.value))):
            return True
    return False

def _loud_connect_wrappers(ctx: Ctx) -> set:
    out = set()
    for sf, fn in ctx.funcs():
        if not CONNECT_RE.search(fn.name) or NOT_CONNECT_RE.search(fn.name):
            continue
        for t in ast.walk(fn):
            if isinstance(t, ast.Try) and any((_is_connect_call(c) for s in t.body for c in ast.walk(s))) and all((handler_exits(h) or _handler_is_loud(h) for h in t.handlers)):
                out.add(fn.name)
    return out

def _stmt_lists(tree: ast.AST):
    for n in ast.walk(tree):
        for attr in ('body', 'orelse', 'finalbody'):
            v = getattr(n, attr, None)
            if isinstance(v, list) and v and isinstance(v[0], ast.stmt):
                yield v

def _stops(stmts: List[ast.stmt]) -> bool:
    for s in stmts:
        for n in ast.walk(s):
            if isinstance(n, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                return True
            if isinstance(n, ast.Call) and (dotted(n.func) in ('sys.exit', 'exit', 'quit', 'os._exit') or call_name(n) in ('fatal', 'die', 'abort')):
                return True
    return False

def _falsy_test_subject(t: ast.AST) -> str:
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
        o = t.operand
        if isinstance(o, ast.Call) and isinstance(o.func, ast.Attribute):
            o = o.func.value
        return target_name(o)
    if isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], (ast.Is, ast.Eq)) and isinstance(t.comparators[0], ast.Constant) and (t.comparators[0].value in (None, False)):
        return target_name(t.left)
    if isinstance(t, ast.BoolOp):
        for v in t.values:
            s = _falsy_test_subject(v)
            if s:
                return s
    return ''

def _call_of(v: Optional[ast.AST], fname: str) -> bool:
    if isinstance(v, ast.Await):
        v = v.value
    return isinstance(v, ast.Call) and call_name(v) == fname

def _caller_checks(ctx: Ctx, fname: str) -> Tuple[int, int]:
    checked = unchecked = 0
    for sf in ctx.sources:
        if sf.tree is None:
            continue
        for body in _stmt_lists(sf.tree):
            for i, s in enumerate(body):
                if isinstance(s, ast.If) and isinstance(s.test, ast.UnaryOp) and isinstance(s.test.op, ast.Not) and _call_of(s.test.operand, fname):
                    if _stops(s.body):
                        checked += 1
                    else:
                        unchecked += 1
                    continue
                if isinstance(s, (ast.Assign, ast.AnnAssign)) and _call_of(s.value, fname):
                    tgt = target_name(s.targets[0] if isinstance(s, ast.Assign) else s.target)
                    ok = False
                    for nxt in body[i + 1:i + 4]:
                        if isinstance(nxt, ast.If) and tgt and (_falsy_test_subject(nxt.test) == tgt) and _stops(nxt.body):
                            ok = True
                            break
                    if ok:
                        checked += 1
                    else:
                        unchecked += 1
                elif isinstance(s, ast.Expr) and _call_of(s.value, fname):
                    unchecked += 1
    return (checked, unchecked)

def _handler_sentinel(h: ast.ExceptHandler) -> bool:
    for n in ast.walk(h):
        if isinstance(n, ast.Return) and (n.value is None or is_empty_literal(n.value)):
            return True
    return False

def _exit_code_fns(ctx: Ctx) -> set:
    out = {'main'}
    for sf, n in ctx.nodes():
        if isinstance(n, ast.Call) and dotted(n.func) in ('sys.exit', 'exit', 'SystemExit') and n.args and isinstance(n.args[0], ast.Call):
            out.add(call_name(n.args[0]))
    return out

def _handler_exit_code(h: ast.ExceptHandler) -> bool:
    return any((isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, int) and (not isinstance(n.value.value, bool)) and (n.value.value != 0) for n in ast.walk(h)))

def _aux_context(ctx: Ctx, sf: SourceFile, line: int) -> bool:
    fn = ctx.enclosing_fn(sf.rel, line)
    base = sf.rel.rsplit('/', 1)[-1]
    return bool(AUX_CONTEXT_RE.search(base) or (fn and AUX_CONTEXT_RE.search(fn[2])))

def _ends_function(tree: ast.AST, node: ast.AST) -> bool:
    for f in ast.walk(tree):
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.body and (f.body[-1] is node):
            return True
    return False

def d_broker_start(ctx: Ctx):
    bad, weak, good, guards = ([], [], [], [])
    connect_seen = []
    wrappers = _loud_connect_wrappers(ctx)
    exit_fns = _exit_code_fns(ctx)
    db_names = set()
    for sf, n in ctx.nodes():
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and CONNECT_RE.search(call_name(n.value)) and DB_MODULE_RE.match(dotted(n.value.func)):
            db_names.update((target_name(t) for t in n.targets))
    for sf in ctx.sources:
        if sf.tree is None:
            continue
        par = None
        for n in ast.walk(sf.tree):
            if _is_connect_call(n) and (not _aux_context(ctx, sf, n.lineno)):
                connect_seen.append(sf.ev(n.lineno))
            if not isinstance(n, ast.Try):
                continue
            conns = [c for s in n.body for c in ast.walk(s) if _is_connect_call(c)]
            if not conns or _aux_context(ctx, sf, n.lineno):
                continue
            delegated = all((call_name(c) in wrappers for c in conns))
            par = par or _parents(sf.tree)
            retry_ok = _retry_then_raise(n, par)
            fn = ctx.enclosing_fn(sf.rel, n.lineno)
            for h in n.handlers:
                if h.type is not None and all((dotted(x) in ('KeyboardInterrupt', 'SystemExit', 'GeneratorExit', 'asyncio.CancelledError', 'CancelledError') for x in (h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]))):
                    continue
                if handler_exits(h) or retry_ok:
                    good.append(sf.ev(h.lineno, '' if handler_exits(h) else 'retries, then stops the bot'))
                    continue
                if fn and fn[2] in exit_fns and _ends_function(sf.tree, n) and (not any((isinstance(x, (ast.While, ast.For)) for x in ast.walk(h)))):
                    good.append(sf.ev(h.lineno, 'top-level handler: the bot stops after logging'))
                    continue
                if delegated or _handler_is_loud(h):
                    continue
                if fn and fn[2] in exit_fns and _handler_exit_code(h):
                    good.append(sf.ev(h.lineno, 'returns a failure exit code to the process'))
                    continue
                if fn and _handler_sentinel(h):
                    chk, unchk = _caller_checks(ctx, fn[2])
                    if chk and (not unchk):
                        good.append(sf.ev(h.lineno, 'returns nothing on failure and the caller stops'))
                    elif unchk:
                        bad.append(sf.ev(h.lineno, 'connect helper returns nothing on failure and a caller goes on without checking'))
                    else:
                        weak.append(sf.ev(h.lineno, 'connect helper returns nothing on failure; caller not found'))
                    continue
                bad.append(sf.ev(h.lineno, 'connection error is caught and the bot keeps going'))
    for sf, n in ctx.nodes():
        if isinstance(n, ast.If):
            subj = None
            t = n.test
            if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
                subj = t.operand
            elif isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.Is) and isinstance(t.comparators[0], ast.Constant) and (t.comparators[0].value is None):
                subj = t.left
            if subj is not None and re.search('(?i)(broker|client|api|conn)$', target_name(subj) or '') and (not re.search('(?i)ai|llm|openai|anthropic|claude|gpt|gemini|model|notif|mail|slack|telegram|discord|sms|push|news|sheet|gspread|drive', target_name(subj) or '')) and (not re.search('(?i)(^|/)(ai|llm|agents?/ai)/', sf.rel)) and (target_name(subj) not in db_names) and (not _aux_context(ctx, sf, n.lineno)):
                if n.body and all((isinstance(s, (ast.Return, ast.Pass, ast.Continue)) for s in n.body)) and (not any((isinstance(s, ast.Raise) for s in n.body))):
                    guards.append(sf.ev(n.lineno, 'silently skips the action when the broker is missing'))
    if bad:
        return result(FAIL, bad + guards, 'A broker connection error is caught without stopping the bot.')
    if weak:
        return result(WARN, weak + guards, LOW_CONF + 'a connect helper returns nothing when the connection fails and no caller that stops on it was found.')
    if guards:
        return result(WARN, guards, 'Code returns quietly when the broker object is missing; make sure startup already failed loudly in that case.')
    if not good:
        for sf, fn in ctx.funcs():
            if CONNECT_RE.search(fn.name) and (not NOT_CONNECT_RE.search(fn.name)) or re.search('(?i)(make|real|build|create|get|init)_?broker', fn.name):
                for r in ast.walk(fn):
                    if isinstance(r, ast.Raise):
                        good.append(sf.ev(r.lineno, 'broker setup raises on failure'))
                        break
    if good:
        return result(PASS, good, 'Broker setup errors stop the bot; check that the crash also alerts you.')
    if connect_seen:
        return result(UNKNOWN, connect_seen, 'Connection errors are not caught here, so the bot would likely crash (that does stop it); check that a crash alerts you.')
    if ctx.live_orders:
        return result(WARN, [sf.ev(n.lineno) for sf, n in ctx.submit_calls][:2], LOW_CONF + 'orders are sent, but no broker login or connection check at startup was found (the client seems to be created lazily), so a broker outage may first show up when an exit is due. Check the broker once at startup and stop loudly if it fails.')
    return result(UNKNOWN, [], 'No broker connection code recognised.')
STATE_ID_RE = re.compile('(?i)pos(ition)?s?($|_)|position|holding|state|journal|book|ledger|portfolio|open_?trades?|store|^trades?$|^orders?$|order_?(map|book|state)')
INMEM_BOOK_RE = re.compile('(?i)^_?(open_|live_|active_|current_|tracked_)?(positions?|holdings?|trades?|legs|position_?book|book|spreads?|orders?)$')
EXT_DB_RE = '(?i)dynamodb|\\.Table\\(|firestore|psycopg|sqlalchemy|pymongo|\\bredis\\.|supabase|asyncpg|cosmos_?client|bigtable'

def _persist_state(ctx: Ctx) -> List[dict]:
    out = []
    for sf, n in ctx.calls():
        d, cn = (dotted(n.func), call_name(n))
        if not (d.endswith(('json.dump', 'json.dumps', 'pickle.dump', 'pickle.dumps', 'yaml.dump', 'yaml.safe_dump', 'sqlite3.connect')) or d.startswith('shelve.') or cn in ('write_text', 'to_json', 'to_csv', 'to_parquet', 'dump')):
            continue
        ids = [x for a in list(n.args) + [k.value for k in n.keywords] for x in names_in(a) if isinstance(x, str) and re.match('^[\\w.\\-]+$', x)]
        if isinstance(n.func, ast.Attribute):
            ids.append(target_name(n.func.value))
        fn = ctx.enclosing_fn(sf.rel, n.lineno)
        if fn:
            ids.append(fn[2])
        ids += [c.name for c in ast.walk(sf.tree) if isinstance(c, ast.ClassDef) and c.lineno <= n.lineno <= (getattr(c, 'end_lineno', c.lineno) or c.lineno)]
        if d.endswith(('json.dumps', 'pickle.dumps')) and (not re.search('(?i)\\.(write|write_text|write_bytes)\\(|os\\.write\\(', sf.code)):
            continue
        ids.append(sf.rel.rsplit('/', 1)[-1][:-3])
        if d.endswith('sqlite3.connect') and re.search('(?i)position|holding|open_?trade', sf.code):
            ids.append('positions')
        if any((STATE_ID_RE.search(i) for i in ids if i)):
            out.append(sf.ev(n.lineno))
    writers = {fn.name for _, fn in ctx.funcs() if any((isinstance(c, ast.Call) and dotted(c.func).endswith(('json.dump', 'json.dumps', 'pickle.dump', 'pickle.dumps', 'yaml.dump', 'yaml.safe_dump')) for c in ast.walk(fn))) and any((isinstance(c, ast.Call) and call_name(c) in ('write', 'replace', 'dump', 'write_text', 'write_bytes') for c in ast.walk(fn)))}
    for sf, n in ctx.calls():
        if call_name(n) in writers:
            ids = [x for a in list(n.args) + [k.value for k in n.keywords] for x in names_in(a) if isinstance(x, str) and re.match('^[\\w.\\-]+$', x)]
            fn = ctx.enclosing_fn(sf.rel, n.lineno)
            if fn and fn[2] in writers:
                continue
            if any((STATE_ID_RE.search(i) for i in ids if i)):
                out.append(sf.ev(n.lineno, 'state written through a project helper'))
    out += ctx.grep('(?i)\\b(create\\s+table(\\s+if\\s+not\\s+exists)?|insert(\\s+or\\s+replace)?\\s+into|replace\\s+into|update)\\s+[\'\\"`]?\\w*(position|holding|open_?trade|order)\\w*')
    unparsed = [sf for sf in ctx.sources if sf.tree is None]
    if unparsed:
        out += ctx.grep('json\\.dump\\(|pickle\\.dump\\(|sqlite3|\\.write_text\\(|shelve\\.|yaml\\.(safe_)?dump\\(', files=unparsed)
    return out

def _inmem_book(ctx: Ctx) -> List[dict]:
    out = []
    for sf, n in ctx.nodes():
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            tg = n.targets if isinstance(n, ast.Assign) else [n.target]
            val = n.value
            if any((INMEM_BOOK_RE.match(target_name(t) or '') and (not isinstance(t, ast.Subscript)) for t in tg)) and val is not None and is_empty_literal(val) and (not isinstance(val, ast.Constant)):
                out.append(sf.ev(n.lineno, 'position book kept in memory'))
    return out

def _broker_reconcile(ctx: Ctx) -> List[dict]:
    rx = re.compile('(?i)reconcil|sync_?(with_)?broker|sync_?positions')

    def reads(node: ast.AST) -> bool:
        return any((isinstance(c, ast.Call) and POSREAD_RE.match(call_name(c)) for c in ast.walk(node)))
    helpers = {fn.name for _, fn in ctx.funcs() if reads(fn)}
    out = []
    for sf, n in ctx.nodes():
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and rx.search(n.name):
            if reads(n) or any((isinstance(c, ast.Call) and call_name(c) in helpers for c in ast.walk(n))):
                out.append(sf.ev(n.lineno, 'reconcile reads broker positions'))
        elif isinstance(n, ast.Call) and rx.search(call_name(n)) and any((reads(a) for a in list(n.args) + [k.value for k in n.keywords])):
            out.append(sf.ev(n.lineno, 'reconcile is given broker positions'))
    return out

def d_restart(ctx: Ctx):
    persist = _persist_state(ctx)
    atomic = ctx.grep('os\\.replace\\(|os\\.rename\\(|\\.replace\\([^)]*tmp|\\.rename\\(|tempfile\\.|atomic')
    reconcile = ctx.grep_names('(?i)reconcil|sync_?(with_)?broker|sync_?positions|recover|restore_?state|load_?state|resume_?(state|positions?|session|from)')
    posread = [sf.ev(n.lineno) for sf, n in ctx.posread_calls] + ctx.grep('[\'\\"][^\'\\"\\n]*/(v\\d+/)?positions[\'\\"/?]|(?i:\\b(op|action|cmd|command|kind|request)[\'\\"]?\\s*(==|:|=)\\s*[\'\\"](get_|list_)?positions[\'\\"])')
    if not ctx.has_orders and (not posread):
        return result(UNKNOWN, [], 'No order or position code recognised.')
    saved = bool(persist)
    quiet = []
    for sf, fn in ctx.funcs():
        if not re.search('(?i)reconcil|recover|restore_?state|sync_?(with_)?broker|sync_?positions', fn.name):
            continue
        for t in ast.walk(fn):
            if isinstance(t, ast.Try) and any((isinstance(c, ast.Call) and POSREAD_RE.match(call_name(c)) for s in t.body for c in ast.walk(s))):
                keeps_local = any((isinstance(c, ast.Call) and c.lineno < t.lineno and re.search('(?i)load|read_?state|restore|from_?disk', call_name(c)) for c in ast.walk(fn)))
                if keeps_local:
                    continue
                if _is_counter_fn(fn) and all((any((isinstance(x, ast.Return) and isinstance(x.value, ast.Constant) and (x.value.value == 0) for x in ast.walk(h))) for h in t.handlers)):
                    continue
                for h in t.handlers:
                    if not handler_exits(h) and (not _handler_is_loud(h)) and any((isinstance(x, (ast.Return, ast.Pass)) for x in h.body)):
                        quiet.append(sf.ev(h.lineno, 'positions read failed: recovery is skipped and the bot goes on'))
    if saved and reconcile and posread and quiet:
        return result(WARN, quiet, 'State is reconciled at startup, but if the broker positions read fails the reconcile is skipped quietly and the bot keeps running without its positions; retry, alert, and refuse to trade until it succeeds.')
    if saved and reconcile and posread:
        if not atomic and (not any((re.search('(?i)sqlite|create\\s+table|insert|replace\\s+into|update\\s', e['snippet']) for e in persist))):
            return result(WARN, persist[:1] + reconcile[:1], 'State is saved and reconciled, but no atomic write (temp file + os.replace) was found; a crash mid-write can corrupt the state file.')
        return result(PASS, reconcile[:2] + persist[:1])
    ext_db = ctx.grep(EXT_DB_RE)
    if ext_db and (not saved):
        return result(NA, ext_db[:2], 'State appears to live in an external database, so a restart of this process loses nothing locally. Check manually that each run re-reads that store and compares it with broker positions.')
    if not saved:
        rebuild = _broker_reconcile(ctx)
        if rebuild and (not _inmem_book(ctx)):
            return result(PASS, rebuild, 'No local position file: the reconcile step reads positions from the broker, so the bot rebuilds from the broker after a restart. Check that nothing needed is kept only in memory (for example exit orders in flight).')
    if saved or reconcile:
        return result(WARN, (persist + reconcile)[:3], 'Some state saving or restore code exists, but no clear reconcile against broker positions at startup was found.')
    open_orders = [e for e in ctx.grep('(?i)\\b(get_?orders|list_?orders|open_?orders|get_?open_?orders|reqopenorders|openorders|orders/open)\\b')]
    if posread and open_orders:
        return result(WARN, posread[:1] + open_orders[:1], 'No saved position state: the bot looks stateless and reads positions and open orders from the broker each run, so a restart loses nothing. Check that no position is kept only in memory.')
    book = _inmem_book(ctx)
    if not book:
        return result(NA, posread[:1], 'No position book was found in files or memory: the bot looks stateless (it %s), so there is nothing to restore after a restart. If it does track positions somewhere, check this manually.' % ('reads positions from the broker' if posread else 'relays orders without tracking positions'))
    return result(FAIL, book, 'Positions are kept in memory, but no saved position state or startup reconcile with the broker was found.')
CID_NAME_RE = '(?i)^(client_?order_?id|clientorderid|orderref|order_ref|newclientorderid|client_?oid|cl_?ord_?id)$'
CID_UNIQUE_RE = re.compile('(?i)uuid|nonce|seq|counter|stamp|time|now|token_hex|urandom|random|rand|next|monotonic|attempt|count|hash|digest|serial|cid|new_?id|make_?id|gen_?id')

def _cid_value_kind(v: ast.AST) -> str:
    if isinstance(v, ast.Constant):
        return 'constant' if isinstance(v.value, str) else 'opaque'
    if isinstance(v, (ast.Name, ast.Attribute)):
        nm = v.id if isinstance(v, ast.Name) else v.attr
        if re.fullmatch('[A-Z][A-Z0-9_]+', nm):
            return 'constant'
    if isinstance(v, ast.JoinedStr) and (not any((isinstance(x, ast.FormattedValue) for x in v.values))):
        return 'constant'
    if any((CID_UNIQUE_RE.search(x) for x in names_in(v) if re.match('^\\w+$', x))):
        return 'unique'
    return 'opaque'

def _is_read_of_cid(v: ast.AST) -> bool:
    if isinstance(v, ast.Call) and call_name(v) in ('getattr', 'get'):
        return any((isinstance(a, ast.Constant) and isinstance(a.value, str) and re.match(CID_NAME_RE, a.value) for a in v.args))
    if isinstance(v, ast.Attribute):
        return bool(re.match(CID_NAME_RE, v.attr))
    if isinstance(v, ast.Subscript):
        sl = v.slice
        return isinstance(sl, ast.Constant) and isinstance(sl.value, str) and bool(re.match(CID_NAME_RE, sl.value))
    return False

def d_client_ids(ctx: Ctx):
    name_re = CID_NAME_RE[:-2] + '|tag)$' if 'tradier' in ctx.brokers else CID_NAME_RE
    if not ctx.has_orders:
        return result(UNKNOWN, [], 'No order-sending code recognised.')
    sent = []
    for sf, n in ctx.nodes():
        pairs = []
        if isinstance(n, ast.Call):
            pairs = [(k.arg, k.value) for k in n.keywords if k.arg]
        elif isinstance(n, ast.Dict):
            pairs = [(k.value, v) for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        elif isinstance(n, ast.Assign):
            pairs = [(t.attr, n.value) for t in n.targets if isinstance(t, ast.Attribute)]
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and re.search('(?i)place|submit|send|order|buy|sell', n.name):
            sent += [(sf.ev(n.lineno), 'opaque') for a in n.args.args + n.args.kwonlyargs if re.match(name_re, a.arg)]
        if isinstance(n, ast.Call) and re.match('(?i)^_?(make|new|gen|generate|build|next|create)_?(client_?order_?id|client_?id|cid|coid|order_?ref)$', call_name(n)):
            sent.append((sf.ev(n.lineno), 'unique'))
        if isinstance(n, ast.Call) and call_name(n) == 'placeOrder' and (len(n.args) >= 3):
            sent.append((sf.ev(n.lineno), _cid_value_kind(n.args[0]) if not isinstance(n.args[0], ast.Constant) else 'constant'))
        for key, val in pairs:
            if re.match(name_re, key) and (not _is_read_of_cid(val)) and (not (isinstance(val, ast.Constant) and val.value is None)):
                sent.append((sf.ev(getattr(n, 'lineno', 1) or 1), _cid_value_kind(val)))
    unparsed = [sf for sf in ctx.sources if sf.tree is None]
    if not sent and unparsed:
        found = ctx.grep('(?i)client_?order_?id|clientorderid|orderref|newclientorderid', files=unparsed)
        if found:
            return result(PASS, found)
    if not sent:
        real = [sf.ev(n.lineno) for sf, n in ctx.submit_calls if not (call_name(n) in ctx._stub_names or ctx._in_sim_class(sf.rel, n.lineno) or SIM_FILE_RE.search(sf.rel))]
        return result(FAIL, real or [sf.ev(n.lineno) for sf, n in ctx.submit_calls], 'Orders are sent but no client order ID is passed with them.')
    kinds = {k for _, k in sent}
    if 'constant' in kinds and 'unique' not in kinds and ('opaque' not in kinds):
        return result(FAIL, [e for e, k in sent if k == 'constant'], 'A client order ID is sent, but it is a fixed value, so it is the same on every order and cannot tell a retry from a new order.')
    return result(PASS, [e for e, k in sent if k != 'constant'] or [e for e, _ in sent])
FILLCHECK_RE = re.compile('(?i)^(get_order|get_order_by_id|get_order_by_client_id|order_status|get_order_status|wait_for_fill|await_fill|wait_fill|is_filled|poll_order|check_order|confirm_fill|confirm_exit|reconcile_exit|orderstatus|filled_qty|filled_quantity|filledquantity|filled_avg_price|avg_fill_price|fills|executions|reqexecutions|filled|wait_for_order|order_history|get_orders|lookup_order|find_order|refresh_order|update_order_status)$')

def _closes_position(stmt: ast.AST) -> bool:
    for n in ast.walk(stmt):
        if isinstance(n, ast.Assign):
            if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) and CLOSED_STR_RE.match(n.value.value):
                return True
            if isinstance(n.value, ast.Name) and CLOSED_STR_RE.match(n.value.id) and n.value.id.isupper() and any((re.search('(?i)state|status|phase', target_name(t) or '') for t in n.targets)):
                return True
            if is_empty_literal(n.value) and any((POSNAME_RE.search(target_name(t) or '') for t in n.targets)) and (not any((isinstance(t, ast.Subscript) for t in n.targets))) or (isinstance(n.value, ast.Constant) and n.value.value is False and any((re.search('(?i)in_?(a_)?(trade|position)|has_?position|is_?open', target_name(t) or '') for t in n.targets))):
                return True
        if isinstance(n, ast.Delete) and any((POSNAME_RE.search(target_name(t) or '') for t in n.targets)):
            return True
        if isinstance(n, ast.Call) and call_name(n) in ('pop', 'clear', 'remove') and isinstance(n.func, ast.Attribute) and POSNAME_RE.search(target_name(n.func.value) or ''):
            return True
        if isinstance(n, ast.Call) and re.match('(?i)^(mark|set)_?(position_?)?(closed|flat)$|^close_position_record$', call_name(n)):
            return True
        if isinstance(n, ast.Call) and _record_close_call(n):
            return True
        if isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and re.match('(?i)^(status|state|outcome|phase|position_?status)$', k.value):
                    vals = [v.body, v.orelse] if isinstance(v, ast.IfExp) else [v]
                    if any((isinstance(x, ast.Constant) and isinstance(x.value, str) and CLOSED_STR_RE.match(x.value) for x in vals)):
                        return True
    return False
BOOK_RECV_RE = re.compile('(?i)(^|\\.|_)(portfolio|journal|ledger|book|tracker|state|store|db|repo|records?|tracked|positions?|open_?trades?|holdings?|trades)$')
BOOK_KEY_RE = re.compile('(?i)^(open|positions?|holdings?|open_?trades?|active(_trades)?|trades|legs)$')

def _record_close_call(n: ast.Call) -> bool:
    nm = call_name(n)
    recv = dotted(n.func.value) if isinstance(n.func, ast.Attribute) else ''
    if re.match('(?i)^(close_trade|record_(exit|close)|log_close|mark_\\w*(closed|flat)|close_position_record|on_(position_)?closed?|remove_position|delete_position|clear_position)$', nm) and (nm != 'close_trade' or (recv and BOOK_RECV_RE.search(recv))):
        return True
    if nm in ('close_position', 'close') and recv and BOOK_RECV_RE.search(recv) and (not re.search('(?i)broker|client|api|ib\\b|session|exchange|trading', recv)):
        return True
    if nm == 'update' and recv and re.search('(?i)state|position|trade|book|record', recv):
        for k in n.keywords:
            if k.arg and re.match('(?i)^(status|state|phase)$', k.arg) and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str) and CLOSED_STR_RE.match(k.value.value):
                return True
    if nm in ('pop', 'clear', 'remove') and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Subscript):
        sl = n.func.value.slice
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str) and BOOK_KEY_RE.match(sl.value):
            return True
    return False

def _subscript_close(n: ast.AST) -> bool:
    if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and (n.value.value in (0, None)) and (not isinstance(n.value.value, bool)):
        return any((isinstance(t, ast.Subscript) and POSNAME_RE.search(target_name(t) or '') for t in n.targets))
    if isinstance(n, ast.Delete):
        for t in n.targets:
            v = t.value if isinstance(t, ast.Subscript) else None
            if isinstance(v, ast.Subscript) and isinstance(v.slice, ast.Constant) and isinstance(v.slice.value, str) and BOOK_KEY_RE.match(v.slice.value):
                return True
    return False

def _uses_fillcheck(node: ast.AST) -> bool:
    for n in ast.walk(node):
        nm = n.attr if isinstance(n, ast.Attribute) else n.id if isinstance(n, ast.Name) else call_name(n) if isinstance(n, ast.Call) else None
        if nm and FILLCHECK_RE.match(nm):
            return True
        if isinstance(n, ast.Attribute) and n.attr in ('status', 'order_status', 'state') and isinstance(getattr(n, 'ctx', None), ast.Load):
            return True
    return False
EXIT_SEND_RE = re.compile('(?i)^_?sell$|^_?(sell|close)_(position|option|contract)s?_?(at_)?market$')
ACCEPT_STR_RE = re.compile('(?i)^(accepted|new|submitted|pending_?new|pending|sent|placed|received|working|accepted_for_bidding|pending_?submit|presubmitted|ok|success)$')
CONFIRM_FN_RE = re.compile('(?i)wait_?(for_?|until_?)?(fill|filled|order|close|exit)|await_?fill|confirm_?(fill|exit|close)|poll_?(order|fill)|reconcile_?exit|ensure_?filled|until_?filled|verify_?(fill|exit)')
EXIT_FN_RE = re.compile('(?i)exit|close|sell|flatten|liquidat|stop_?out|take_?profit|unwind|cover|square_?off')
BARE_SEND_RE = re.compile('(?i)^(submit|place|send_?order|execute_?order|place_?trade|order)$')
SELL_ARG_RE = re.compile('(?i)^(sell|sell_to_close|buy_to_close|stc|btc|close|sell_short)$')

def _mentions_fill(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search('(?i)fill', n.value):
            return True
        nm = n.attr if isinstance(n, ast.Attribute) else n.id if isinstance(n, ast.Name) else call_name(n) if isinstance(n, ast.Call) else ''
        if nm and re.search('(?i)fill|executions?$', nm):
            return True
    return False

def _poll_loop(node: ast.AST, after: int=0) -> bool:
    for n in ast.walk(node):
        if isinstance(n, (ast.While, ast.For, ast.AsyncFor)) and (n.lineno >= after or n.lineno <= after <= (getattr(n, 'end_lineno', 0) or 0)) and (_uses_fillcheck(n) or any((isinstance(x, ast.Constant) and x.value == 'status' for x in ast.walk(n)))) and _mentions_fill(n):
            return True
    return False

def _sells(c: ast.Call) -> bool:
    for a in list(c.args) + [k.value for k in c.keywords]:
        for x in ast.walk(a):
            if isinstance(x, ast.Constant) and isinstance(x.value, str) and SELL_ARG_RE.match(x.value):
                return True
            if isinstance(x, ast.Attribute) and re.match('(?i)^(sell|sell_to_close|buy_to_close)$', x.attr):
                return True
            if isinstance(x, ast.Name) and re.match('(?i)^(sell|sell_to_close|buy_to_close)$', x.id):
                return True
    return False

def _exit_sends(fn: ast.AST) -> List[ast.Call]:
    named_exit = bool(EXIT_FN_RE.search(fn.name))
    out = []
    for c in ast.walk(fn):
        if not isinstance(c, ast.Call):
            continue
        nm = call_name(c)
        recv = dotted(c.func.value) if isinstance(c.func, ast.Attribute) else ''
        if _record_close_call(c):
            continue
        if EXIT_SEND_RE.match(nm) or (CLOSE_SEND_RE.match(nm) and (not (recv and BOOK_RECV_RE.search(recv)))):
            out.append(c)
        elif SUBMIT_RE.match(nm) and (named_exit or _sells(c)):
            out.append(c)
        elif BARE_SEND_RE.match(nm) and named_exit and recv:
            out.append(c)
    return out

def _accepted_as_filled(ctx: Ctx) -> List[dict]:
    out = []
    for sf, n in ctx.nodes():
        if not isinstance(n, ast.If) or not isinstance(n.test, ast.Compare):
            continue
        if not any((isinstance(op, (ast.In, ast.Eq)) for op in n.test.ops)):
            continue
        vals = []
        for comp in n.test.comparators:
            if isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
                vals += [e.value for e in comp.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            elif isinstance(comp, ast.Constant) and isinstance(comp.value, str):
                vals.append(comp.value)
        if any((ACCEPT_STR_RE.match(v) for v in vals)) and any((_closes_position(st) for st in n.body)):
            out.append(sf.ev(n.lineno, 'an accepted (not yet filled) order is treated as a filled exit'))
    return out

def d_exit_confirm(ctx: Ctx):
    defined: Dict[str, list] = {}
    for _, fn in ctx.funcs():
        defined.setdefault(fn.name, []).append(fn)
    memo: Dict[str, bool] = {}

    def helper_polls(name: str) -> bool:
        if name not in memo:
            memo[name] = any((_poll_loop(d) for d in defined.get(name, [])))
        return memo[name]

    def confirms(fn: ast.AST, sends: List[ast.Call]) -> bool:
        first = min((c.lineno for c in sends))
        if _poll_loop(fn, first):
            return True
        for c in ast.walk(fn):
            if isinstance(c, ast.Call) and getattr(c, 'lineno', 0) >= first and CONFIRM_FN_RE.search(call_name(c)):
                if call_name(c) not in defined or any((isinstance(x, (ast.While, ast.For)) for d in defined[call_name(c)] for x in ast.walk(d))):
                    return True
        return any((call_name(c) in defined and helper_polls(call_name(c)) for c in sends))
    bad = _accepted_as_filled(ctx)
    good, unconfirmed = ([], [])
    for sf, fn in ctx.funcs():
        sends = _exit_sends(fn)
        if not sends:
            continue
        first = min((c.lineno for c in sends))
        marks = [st for st in ast.walk(fn) if isinstance(st, ast.stmt) and getattr(st, 'lineno', 0) > first and (not isinstance(st, (ast.If, ast.For, ast.While, ast.Try, ast.With, ast.FunctionDef, ast.AsyncFunctionDef))) and (_closes_position(st) or any((_subscript_close(x) for x in ast.walk(st))))]
        ok = confirms(fn, sends)
        if marks and (not ok):
            bad.append(sf.ev(marks[0].lineno, 'position marked closed after the exit order was sent, without waiting for the fill'))
        elif ok:
            good.append(sf.ev(first, 'exit waits for the broker fill'))
        else:
            unconfirmed.append(sf.ev(first, 'exit order sent; no fill check on this path'))
    if bad:
        return result(FAIL, bad, 'Looks like an accepted order is treated as a filled exit.')
    if good:
        return result(PASS, good)
    deferred = []
    for sf, n in ctx.nodes():
        if isinstance(n, ast.If) and (_uses_fillcheck(n.test) or any((isinstance(x, ast.Constant) and isinstance(x.value, str) and re.match('(?i)^(filled|fill|executed)$', x.value) for x in ast.walk(n.test)))) and _mentions_fill(n.test) and any((_closes_position(st) or any((_subscript_close(x) for x in ast.walk(st))) for st in n.body)):
            deferred.append(sf.ev(n.lineno, 'the position is closed when the order reports a fill'))
    polls = [sf.ev(getattr(n, 'lineno', 1), 'order fill is polled') for sf, n in ctx.nodes() if isinstance(n, (ast.While, ast.For)) and _uses_fillcheck(n) and _mentions_fill(n)]
    if deferred:
        return result(PASS, deferred + unconfirmed[:1], 'Exits do not mark the position closed when the order is sent; a fill handler closes it (make sure it runs for exits).')
    if not ctx.has_orders and (not unconfirmed):
        return result(UNKNOWN, [], 'No order-sending code recognised.')
    if unconfirmed:
        return result(WARN, unconfirmed, 'Exit orders are sent, but no wait for the broker fill was found on the exit path; check that the position stays open until the fill is confirmed.')
    if polls:
        return result(PASS, polls, 'No separate exit path was recognised; the bot polls orders for fills.')
    return result(WARN, [sf.ev(n.lineno) for sf, n in ctx.submit_calls], 'Orders are sent, but no fill confirmation was recognised; check how exits are confirmed.')

def d_backoff(ctx: Ctx):
    rate = ctx.grep('\\b429\\b|(?i:too many requests|ratelimit|rate_limit|retry[-_]after|x-ratelimit)')
    back = ctx.grep('(?i)backoff|tenacity|delays?\\s*(:[^=\\n]*)?=\\s*\\(\\s*1(\\.0)?\\s*,\\s*2|delays\\[|\\bRetry\\(|wait_exponential|backoff_factor|exponential|\\*\\*\\s*\\(?\\s*(attempt|attempts|i|n|k|tries|try_?num|retry|retries|tries_left)\\b|\\b2\\s*\\*\\*\\s*\\w+|(delay|wait|sleep_s|pause|backoff)\\w*\\s*(\\*=|=\\s*min\\([^)]*\\*\\s*2)')
    fixed = []
    for sf, n in ctx.nodes():
        if isinstance(n, (ast.While, ast.For)):
            for t in ast.walk(n):
                if isinstance(t, ast.ExceptHandler) and (not handler_exits(t)):
                    for c in ast.walk(t):
                        if isinstance(c, ast.Call) and dotted(c.func) in ('time.sleep', 'sleep', 'asyncio.sleep') and c.args and isinstance(c.args[0], ast.Constant):
                            fixed.append(sf.ev(c.lineno, 'retry loop with a fixed delay'))
    http = any((re.match('^(requests|httpx|aiohttp|urllib3?|http\\.client)\\b', i) for i in ctx.imports))
    if not (http or ctx.brokers or ctx.has_orders):
        return result(UNKNOWN, [], 'No broker or HTTP code recognised.')
    if rate and back:
        if fixed:
            return result(WARN, fixed + back[:1], 'Backoff exists, but some retry loops use a fixed delay.')
        return result(PASS, rate[:1] + back[:2])
    if rate or back:
        return result(WARN, (rate + back + fixed)[:3], 'Partial: found %s but not %s.' % ('429 handling' if rate else 'backoff', 'backoff' if rate else '429 handling'))
    if http:
        return result(FAIL, fixed, 'Raw HTTP calls with no 429 handling or backoff found.')
    return result(WARN, fixed, 'No 429 handling or backoff found in your code; your broker SDK may retry some calls itself, so check your own loops.')

def _is_counter_fn(fn: ast.AST) -> bool:
    if re.search('(?i)reconcil|count|^n_|num_|sync|clean|prune|purge|_changes?$', fn.name):
        return True
    counters = {target_name(a.target) for a in ast.walk(fn) if isinstance(a, ast.AugAssign) and isinstance(a.op, ast.Add) and isinstance(a.value, ast.Constant) and (a.value.value == 1)}
    return any((isinstance(r, ast.Return) and isinstance(r.value, ast.Name) and (r.value.id in counters) for r in ast.walk(fn)))

def _local_file_read(t: ast.Try) -> bool:
    calls = [c for s in t.body for c in ast.walk(s) if isinstance(c, ast.Call)]
    local = any((call_name(c) in ('open', 'read_text', 'read_bytes') or re.match('^(json|pickle|yaml|csv)\\.', dotted(c.func)) for c in calls))
    broker = any((POSREAD_RE.match(call_name(c)) or re.search('(?i)broker|client|api|ib\\b|session|requests|http', dotted(c.func)) for c in calls))
    return local and (not broker)
REPORT_RE = re.compile('(?i)report|digest|summary|e?mail|dashboard|morning|weekly|stats|analytics|backfill|export')
SINGLE_POS_RE = re.compile('(?i)^(get_?(open_)?position|fetch_?position|position|get_position_for\\w*|open_?position_?for|get_?holding)$')

def _falsy_or_zero_subject(t: ast.AST) -> str:
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
        o = t.operand
        if isinstance(o, ast.Call) and call_name(o) == 'len' and o.args:
            o = o.args[0]
        return target_name(o)
    if isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.comparators[0], ast.Constant):
        v, op, left = (t.comparators[0].value, t.ops[0], t.left)
        if isinstance(left, ast.Call) and call_name(left) == 'len' and left.args:
            left = left.args[0]
        if isinstance(op, (ast.LtE, ast.Eq)) and v == 0 and (not isinstance(v, bool)) or (isinstance(op, ast.Lt) and v == 1) or (isinstance(op, (ast.Is, ast.Eq)) and v is None):
            return target_name(left)
    if isinstance(t, ast.BoolOp):
        for v in t.values:
            x = _falsy_or_zero_subject(v)
            if x:
                return x
    return ''

def _drives_close(fn: ast.AST, names: set) -> Optional[ast.AST]:
    for n in ast.walk(fn):
        if isinstance(n, ast.If) and _falsy_or_zero_subject(n.test) in names and any((_closes_position(st) or any((_subscript_close(x) for x in ast.walk(st))) for st in n.body)):
            return n
    return None

def _is_posread(c: ast.AST) -> bool:
    nm = call_name(c) if isinstance(c, ast.Call) else ''
    return bool(nm) and nm[0].islower() and bool(POSREAD_RE.match(nm) or SINGLE_POS_RE.match(nm))

def _phantom_idioms(ctx: Ctx) -> Tuple[List[dict], List[dict]]:
    bad, weak = ([], [])
    for sf, fn in ctx.funcs():
        if REPORT_RE.search(sf.rel.rsplit('/', 1)[-1]) or REPORT_RE.search(fn.name):
            continue
        for t in ast.walk(fn):
            if not isinstance(t, ast.Try) or _local_file_read(t):
                continue
            reads = [c for st in t.body for c in ast.walk(st) if _is_posread(c)]
            if not reads:
                continue
            assigned = set()
            for st in t.body:
                for a in ast.walk(st):
                    if isinstance(a, ast.Assign) and any((_is_posread(c) for c in ast.walk(a.value))):
                        assigned.update((target_name(x) for x in a.targets))
            for h in t.handlers:
                if handler_exits(h) or _handler_is_loud(h):
                    continue
                empties = [a for a in ast.walk(h) if isinstance(a, ast.Assign) and is_empty_literal(a.value) and any((target_name(x) in assigned for x in a.targets))]
                if empties:
                    drv = _drives_close(fn, assigned)
                    if drv is not None:
                        bad.append(sf.ev(empties[0].lineno, "a failed positions read becomes 'no positions' and the position is then marked flat"))
                    else:
                        weak.append(sf.ev(empties[0].lineno, "a failed positions read becomes 'no positions'"))
                    continue
                code_check = any((isinstance(x, ast.Constant) and x.value in (404, '404') for x in ast.walk(h))) or any((isinstance(x, ast.Attribute) and re.search('(?i)status_?code|code$', x.attr) for x in ast.walk(h)))
                if broad_handler(h) and (not code_check) and any((SINGLE_POS_RE.match(call_name(c)) and call_name(c)[0].islower() for c in reads)) and any((isinstance(x, (ast.Return, ast.Continue)) for x in ast.walk(h))) and (any((isinstance(x, ast.Pass) for x in h.body)) is False):
                    bad.append(sf.ev(h.lineno, "any error reading the position is treated as 'no position'"))
        tracked = set()
        for a in ast.walk(fn):
            if isinstance(a, ast.Assign) and isinstance(a.value, ast.Call) and (call_name(a.value) == 'get') and (len(a.value.args) == 2) and isinstance(a.value.args[1], ast.Constant) and (a.value.args[1].value in (0, 0.0, None)) and isinstance(a.value.func, ast.Attribute) and (any((_is_posread(c) for c in ast.walk(a.value.func.value))) or POSNAME_RE.search(target_name(a.value.func.value) or '')):
                tracked.update((target_name(x) for x in a.targets))
        if tracked:
            for a in ast.walk(fn):
                if isinstance(a, ast.Assign) and any((isinstance(x, ast.Name) and x.id in tracked for x in ast.walk(a.value))):
                    tracked.update((target_name(x) for x in a.targets))
            drv = _drives_close(fn, tracked)
            if drv is not None:
                bad.append(sf.ev(drv.lineno, 'a positions read that does not list the symbol (default 0) closes the trade'))
    for sf, n in ctx.nodes():
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or) and (len(n.values) >= 2) and is_empty_literal(n.values[-1]) and (not isinstance(n.values[-1], ast.Constant)):
            if any((isinstance(v, ast.Call) and (_is_posread(v) or (call_name(v) == 'get' and v.args and isinstance(v.args[0], ast.Constant) and isinstance(v.args[0].value, str) and re.match('(?i)^(positions?|holdings?)$', v.args[0].value))) for v in n.values[:-1])):
                if not REPORT_RE.search(sf.rel.rsplit('/', 1)[-1]):
                    weak.append(sf.ev(n.lineno, "a missing positions field silently becomes 'no positions'"))
    return (bad, weak)

def d_phantom(ctx: Ctx):
    bad, weak = ([], [])
    for sf, fn in ctx.funcs():
        if not POSNAME_RE.search(fn.name) or REPORT_RE.search(sf.rel.rsplit('/', 1)[-1]) or REPORT_RE.search(fn.name):
            continue
        counter = _is_counter_fn(fn)
        pairs = [(t, h) for t in ast.walk(fn) if isinstance(t, ast.Try) for h in t.handlers]
        for t, h in pairs:
            if handler_exits(h):
                continue
            local = _local_file_read(t)
            for s in ast.walk(h):
                if isinstance(s, ast.Return) and is_empty_literal(s.value) and (s.value is not None) and (not (isinstance(s.value, ast.Constant) and isinstance(s.value.value, bool))):
                    v = s.value
                    if isinstance(v, ast.Constant) and isinstance(v.value, (int, float)) and counter:
                        continue
                    if isinstance(v, ast.Constant) and v.value is None:
                        continue
                    if local:
                        weak.append(sf.ev(s.lineno, "a failed read of the bot's own positions file returns empty"))
                        continue
                    bad.append(sf.ev(s.lineno, "a failed positions read returns 'empty' (looks flat)"))
                if isinstance(s, ast.Assign) and is_empty_literal(s.value) and any((POSNAME_RE.search(target_name(x) or '') for x in s.targets)):
                    (weak if local else bad).append(sf.ev(s.lineno, 'a failed positions read sets positions to empty'))
    for sf, n in ctx.nodes():
        if isinstance(n, ast.If):
            t, subj = (n.test, None)
            if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
                subj = t.operand
            elif isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.Eq):
                if isinstance(t.left, ast.Call) and call_name(t.left) == 'len' and t.left.args and isinstance(t.comparators[0], ast.Constant) and (t.comparators[0].value == 0):
                    subj = t.left.args[0]
                elif isinstance(t.comparators[0], (ast.List, ast.Dict)) and is_empty_literal(t.comparators[0]):
                    subj = t.left
                elif isinstance(t.comparators[0], ast.Constant) and t.comparators[0].value == 0:
                    subj = t.left
            if subj is None:
                continue
            if isinstance(subj, ast.Subscript) and n.body and all((isinstance(s, ast.Delete) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and (call_name(s.value) == 'pop')) for s in n.body)):
                continue
            sname = target_name(subj) if not isinstance(subj, ast.Call) else call_name(subj)
            if isinstance(subj, ast.Call) and POSREAD_RE.match(call_name(subj)):
                sname = 'positions'
            if sname and re.search('(?i)^(broker_|live_|open_|current_|all_|real_)?pos(ition)?s?$|^qty$|^(broker|live|held|open)_?qty$|positions$', sname):
                if any((_closes_position(s) for s in n.body)):
                    bad.append(sf.ev(n.lineno, 'an empty positions read marks the position closed'))
    pb, pw = _phantom_idioms(ctx)
    bad += pb
    weak += pw
    if bad:
        return result(FAIL, bad, 'An empty or failed positions read appears to be treated as flat.')
    if weak:
        return result(WARN, weak, LOW_CONF + "a failed positions read returns None or 'no positions' (or a failed read of the bot's own positions file returns empty) instead of raising.")
    if ctx.posread_calls:
        return result(PASS, [sf.ev(n.lineno) for sf, n in ctx.posread_calls][:1], "No 'empty read = closed' pattern found (static check only).")
    return result(UNKNOWN, [], 'No positions read recognised.')
STARTUP_FN_RE = re.compile('(?i)^(__init__|_?(start|startup|setup|initiali[sz]e|init|boot|bootstrap|warm_?up|on_?start|connect)|\\w*(recover|restore|rehydrate|resume|startup|on_start|load_state|initial_sync|at_start)\\w*)$')
RECON_FN_RE = re.compile('(?i)audit|reconcil|compare|verify|desync|mismatch|drift|orphan|untracked|external')

def d_flat_check(ctx: Ctx):
    pat = '(?i)exit_?guard|flat_?check|am_?i_?flat|is_?flat|assert_?flat|verify_?flat|ensure_?flat|check_?flat|not_?flat|eod_?guard|confirm_?flat|still_?open_?check|flatten_?check'
    rx = re.compile(pat)
    broker_read = re.compile('(?i)position|holding|portfolio|open_?orders|get_?orders|list_?orders|orders/open|reqopenorders|openorders')
    defined = {fn.name: fn for _, fn in ctx.funcs()}

    def direct_read(node: ast.AST) -> bool:
        return any((isinstance(c, ast.Call) and POSREAD_RE.match(call_name(c)) and (call_name(c) not in defined) or (isinstance(c, ast.Call) and re.search('(?i)broker|client|api|\\bib\\b|session|gateway', dotted(c.func)) and broker_read.search(call_name(c))) or (isinstance(c, ast.Constant) and isinstance(c.value, str) and ('/positions' in c.value)) for c in ast.walk(node)))

    def reads_broker(node: ast.AST) -> bool:
        if direct_read(node):
            return True
        for c in ast.walk(node):
            if isinstance(c, ast.Call) and call_name(c) in defined and (defined[call_name(c)] is not node) and (POSREAD_RE.match(call_name(c)) or broker_read.search(call_name(c))) and direct_read(defined[call_name(c)]):
                return True
        return False
    ev, gates = ([], [])
    for sf, fn in ctx.funcs():
        if rx.search(fn.name):
            (ev if reads_broker(fn) else gates).append(sf.ev(fn.lineno))
    for sf in ctx.sources + ctx.aux:
        if rx.search(sf.rel.rsplit('/', 1)[-1]) and (sf.tree is None or reads_broker(sf.tree)):
            ev.append({'file': sf.rel, 'line': 1, 'snippet': '(file name)'})
    ev += ctx.grep(pat, files=ctx.aux)
    sched = [sf for sf in ctx.aux if re.search('(?i)\\bcron\\b|schedule|OnCalendar|crontab', sf.text) or re.search('(?i)crontab|\\.timer$', sf.rel)]
    backup = [{'file': sf.rel, 'line': 1, 'snippet': '(scheduled job)'} for sf in sched if re.search('(?i)flatten|close_?all|eod_?(exit|close|check)|exit_?guard|flat_?check', sf.text)]
    if backup and (not ev):
        return result(PASS, backup, 'A separately scheduled job flattens before the close (outside the main loop); make sure it re-reads broker positions and alerts a person if anything is left.')
    if ev:
        return result(PASS, ev, "A flat check exists; make sure it asks the broker, not the bot's own state, and that it runs separately from the main loop.")
    eod_read = [sf.ev(fn.lineno, 'end-of-day exit reads broker positions') for sf, fn in ctx.funcs() if EOD_FN_RE.search(fn.name) and reads_broker(fn)]
    if eod_read:
        return result(PASS, eod_read, "The end-of-day exit reads the broker's positions itself; make sure it runs separately from the main loop and alerts a person if anything is left.")
    if gates and (not ctx.has_orders):
        return result(UNKNOWN, gates, 'No order code recognised.')
    if not ctx.has_orders:
        return result(UNKNOWN, [], 'No order code recognised.')
    recon = ctx.grep_names('(?i)unmanaged|untracked_?(position|option|pos)|(adopt|flatten|close|find)_untracked|unexpected_at_broker|missing_at_broker|stray_?(position|at)|unknown_?positions?$')
    if recon:
        return result(WARN, recon, 'No dedicated "am I flat?" guard, but the bot compares broker positions with its own records and handles positions it does not track; make sure that comparison also runs 10-15 minutes before the close and alerts a person.')
    if gates:
        return result(WARN, gates, "A function is named like a flat check, but it does not read broker positions or orders itself (looks like an entry gate on the bot's own state); an exit guard must ask the broker after the exits and alert a person.")

    def pos_direct(node: ast.AST) -> bool:
        return any((isinstance(c, ast.Call) and POSREAD_RE.match(call_name(c)) and (call_name(c) not in defined) or (isinstance(c, ast.Call) and re.search('(?i)broker|client|api|\\bib\\b|session|gateway', dotted(c.func)) and re.search('(?i)position|portfolio|holding', call_name(c))) or (isinstance(c, ast.Constant) and isinstance(c.value, str) and ('/positions' in c.value or c.value == 'positions')) for c in ast.walk(node)))

    def pos_read(node: ast.AST) -> bool:
        if pos_direct(node):
            return True
        return any((isinstance(c, ast.Call) and call_name(c) in defined and (defined[call_name(c)] is not node) and re.search('(?i)position|portfolio|holding', call_name(c)) and pos_direct(defined[call_name(c)]) for c in ast.walk(node)))
    periodic = []
    for sf, fn in ctx.funcs():
        if STARTUP_FN_RE.match(fn.name) or not pos_read(fn):
            continue
        if not (RECON_FN_RE.search(fn.name) or any((isinstance(c, ast.Call) and RECON_FN_RE.search(call_name(c)) and any((pos_read(a) for a in c.args)) for c in ast.walk(fn)))):
            continue
        callers = [ctx.enclosing_fn(r, ln) for r, ln in ctx.refs.get(fn.name, []) if not (r == sf.rel and fn.lineno <= ln <= (getattr(fn, 'end_lineno', fn.lineno) or fn.lineno))]
        names = [c[2] for c in callers if c]
        if names and all((STARTUP_FN_RE.match(x) for x in names)):
            continue
        periodic.append(sf.ev(fn.lineno, 'broker positions read during the session'))
    if periodic:
        return result(WARN, periodic, 'No dedicated "am I flat?" guard was found, but broker positions are read during the session (not only at startup); check that one such read runs shortly before the close.')
    return result(FAIL, [], 'No separate end-of-day "am I flat?" check against the broker was found (broker positions are read only at startup, or never).')
HARD_CLOSE_RES = ['\\b(?:dt_?|d)?time\\(\\s*(?:hour\\s*=\\s*)?(1[456])\\s*,\\s*(?:minute\\s*=\\s*)?(\\d{1,2})', '[\'\\"](1[456]):([0-5]\\d)(?::\\d\\d)?[\'\\"]', '\\b(?:hour\\s*=\\s*)(1[456])\\s*,\\s*minute\\s*=\\s*(\\d{1,2})', '[\'\\"]0?([34]):([0-5]\\d)\\s*(?:pm|PM)[\'\\"]', '\\.hour\\s*(?:>=|==|>)\\s*(1[56])\\b()', '\\b(1[456])\\s*\\*\\s*60\\s*\\+\\s*([0-5]?\\d)\\b']
NONLIVE_RE = re.compile('(?i)(^|/)(backtests?|backtesting|research|notebooks?|examples?|samples?|docs?|benchmarks?)(/|$)|synthetic|simulat|backtest|_bt\\.py$')

def _close_like(h: int, m: int) -> bool:
    if h in (3, 4):
        h += 12
    return h == 14 and m >= 30 or h == 15 or (h == 16 and m <= 15)

def d_half_days_hard(ctx: Ctx) -> List[dict]:
    if getattr(ctx, '_hard_cache', None) is not None:
        return ctx._hard_cache
    hard = []
    for rx in HARD_CLOSE_RES:
        for sf in ctx.sources:
            if NONLIVE_RE.search(sf.rel):
                continue
            for m in re.finditer(rx, sf.code):
                h = int(m.group(1))
                mi = int(m.group(2)) if m.group(2) else 0
                if _close_like(h, mi):
                    hard.append(sf.ev(sf.line_of(m.start()), 'hard-coded close-time'))
    for sf in ctx.sources:
        if NONLIVE_RE.search(sf.rel):
            continue
        for m in re.finditer('(?i)\\bminute\\w*\\b\\W{0,4}\\s*(>=|>|==)\\s*(8[7-9]\\d|9[0-6]\\d)\\b', sf.code):
            v = int(m.group(2))
            if _close_like(v // 60, v % 60):
                hard.append(sf.ev(sf.line_of(m.start()), 'hard-coded close-time (minute of day)'))
    ctx._hard_cache = hard
    return hard
EXIT_WORD_RE = re.compile('(?i)exit|flat|close|eod|liquidat|deadline|sell|cutoff|stop_?time')

def _lead_from_close(ctx: Ctx) -> Tuple[List[dict], set]:
    out, used = ([], set())
    for sf, n in ctx.nodes():
        if not (isinstance(n, ast.BinOp) and isinstance(n.op, ast.Sub)):
            continue
        dyn = [x for x in ast.walk(n.left) if isinstance(x, (ast.Attribute, ast.Call, ast.Subscript))]
        if not dyn:
            continue
        try:
            left = ast.unparse(n.left)
        except Exception:
            continue
        if re.search('(?i)close', left) and re.search('(?i)next_close|market_?close|session_?close|schedule|calendar|clock|close_?(time|at|dt)', left) and (not re.search('(?i)replace\\(\\s*hour|time\\(\\s*1[56]|(?-i:(^|\\.)[A-Z][A-Z0-9_]{3,})\\s*$', left)):
            out.append(sf.ev(n.lineno, 'deadline = reported close minus a lead time'))
            fn = ctx.enclosing_fn(sf.rel, n.lineno)
            if fn:
                node = next((f for f in ast.walk(sf.tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.lineno == fn[0]), None)
                if node is not None:
                    used.update((x for x in names_in(node) if re.match('^\\w+$', x)))
                    used.add(fn[2])
    return (out, used)

def d_half_days(ctx: Ctx):
    hard = d_half_days_hard(ctx)
    cal = [e for e in ctx.grep('exchange_calendars|pandas_market_calendars|trading_calendars|market_calendar|get_calendar\\(|GetCalendarRequest|get_clock\\(|next_close|markets/calendar|markets/clock|liquidHours|tradingHours|is_early_close|\\.calendar\\(|/v\\d/calendar|/v\\d/clock|get_market_hours|markets/hours|market_hours\\(|(?i:(market|session)_?close\\w*\\s*=\\s*[^\\n]*(calendar|clock|schedule|get_|\\.close\\b))|early_closes|holidays\\.NYSE|NYSE\\w*Calendar')]
    custom = ctx.grep('(?i)half_?days?|early_?close|short_?day|\\btime\\(\\s*13\\s*,\\s*0\\s*\\)|[\'\\"]13:00')
    weekend = ctx.grep('weekday\\(\\)\\s*(>=|>|in|==)\\s*|isoweekday\\(\\)\\s*(>=|>|in)')
    good = cal + custom
    lead, lead_inputs = _lead_from_close(ctx)
    cal_files = {e['file'] for e in good}
    hard = [e for e in hard if e['file'] not in cal_files]
    exit_hard = [e for e in hard if EXIT_WORD_RE.search(e['snippet']) or 'minute of day' in e.get('note', '')]

    def feeds_lead(e):
        m = re.match('\\s*(?:self\\.)?(\\w+)\\s*(?::[^=]*)?=', e['snippet']) or re.match('\\s*[\'\\"]?(\\w+)[\'\\"]?\\s*:', e['snippet'])
        return bool(m and m.group(1) in lead_inputs)
    own_exit = [e for e in exit_hard if not feeds_lead(e)]
    if lead and (not own_exit) and (good or any(('next_close' in e['snippet'] or 'market_close' in e['snippet'] for e in lead))):
        return result(PASS, lead[:2] + good[:1], 'The exit deadline is computed as a lead time before the close the broker or calendar reports, so early closes move it too%s.' % ('; the fixed times found are that lead time or fallbacks' if hard else ''))
    if hard and (not good):
        if exit_hard:
            return result(FAIL, exit_hard + weekend, 'Close times are hard-coded and no exchange calendar or half-day handling was found.')
        return result(WARN, hard + weekend, LOW_CONF + 'fixed afternoon times are hard-coded and no exchange calendar was found; check whether any exit depends on them.')
    if weekend and (not good):
        return result(WARN, weekend, LOW_CONF + 'only a weekend check was found; holidays and half days may not be handled.')
    if exit_hard and good:
        return result(WARN, exit_hard + good[:1], 'A calendar is used, but exit/close times are also hard-coded; check they are fallbacks or offsets from the calendar close.')
    if hard and good:
        return result(PASS, good[:2] + hard[:1], 'Exits use a calendar; fixed entry-window times were also found (fine as long as no exit depends on them).')
    if good:
        return result(PASS, good)
    return result(UNKNOWN, [], 'No market-hours code recognised.')
DISPLAY_FILE_RE = re.compile('(?i)(^|/)(pages?|ui|web|static|site|frontend|dashboards?|reports?)(/|$)|(^|/|_)(dashboard|report|build_\\w+|page)\\w*\\.py$')

def _date_literal(e: ast.AST) -> str:
    if isinstance(e, ast.Constant) and isinstance(e.value, str):
        m = re.fullmatch('20\\d\\d-(\\d\\d-\\d\\d)', e.value.strip())
        return m.group(1) if m else ''
    if isinstance(e, ast.Call) and call_name(e) == 'date' and (len(e.args) == 3) and all((isinstance(a, ast.Constant) and isinstance(a.value, int) for a in e.args)) and (2000 <= e.args[0].value < 2100):
        return '%02d-%02d' % (e.args[1].value, e.args[2].value)
    return ''

def _typed_date_lists(sf: SourceFile) -> List[dict]:
    if sf.tree is None:
        dates = list(re.finditer('[\'\\"]20\\d\\d-\\d\\d-\\d\\d[\'\\"]|\\bdate\\(\\s*20\\d\\d\\s*,', sf.code))
        bounds = [m for m in dates if re.search('-(01-01|12-31)', m.group(0))]
        if len(dates) >= 5 and len(bounds) * 2 < len(dates):
            return [sf.ev(sf.line_of(dates[0].start()), 'hand-typed date list')]
        return []
    named = set()
    for n in ast.walk(sf.tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            tg = n.targets if isinstance(n, ast.Assign) else [n.target]
            if any((re.search('(?i)holiday|early_?close|half_?day|market_?closed', target_name(t)) for t in tg)) and n.value is not None:
                named.update((id(x) for x in ast.walk(n.value)))
    for n in ast.walk(sf.tree):
        if isinstance(n, (ast.List, ast.Set, ast.Tuple)):
            elts = list(n.elts)
        elif isinstance(n, ast.Dict):
            if any((isinstance(k, ast.Constant) and isinstance(k.value, str) and re.fullmatch('[A-Z][A-Z.]{0,5}', k.value) for k in n.keys)):
                continue
            elts = [k for k in n.keys if k is not None] + list(n.values)
        else:
            continue
        dates = [_date_literal(e) for e in elts]
        dates = [d for d in dates if d]
        bounds = [d for d in dates if d in ('01-01', '12-31')]
        need = 2 if id(n) in named else 5
        if len(dates) >= need and (need == 2 or len(bounds) * 2 < len(dates)):
            return [sf.ev(n.lineno, 'hand-typed date list')]
    return []

def d_calendar_end(ctx: Ctx):
    lib = ctx.grep('exchange_calendars|pandas_market_calendars|trading_calendars|get_calendar\\(|GetCalendarRequest|markets/calendar')
    hand = []
    live = [sf for sf in ctx.sources if not NONLIVE_RE.search(sf.rel) and (not DISPLAY_FILE_RE.search(sf.rel))]
    for sf in live:
        hand += _typed_date_lists(sf)
    checks = []
    for sf, n in ctx.nodes():
        if isinstance(n, ast.Raise) and n.exc is not None:
            txt = ' '.join(names_in(n.exc))
            if re.search('(?i)calendar|cover|exhaust|out of range|beyond|outside|holiday list|last (day|date)', txt):
                checks.append(sf.ev(n.lineno))
        if isinstance(n, ast.ClassDef) and re.search('(?i)calendar\\w*(error|exhaust)|exhaust', n.name):
            checks.append(sf.ev(n.lineno))
    checks += ctx.grep_names('(?i)^\\w*holidays?\\w*_through$|covered_?(until|through)|calendar_?coverage|holidays?_?(valid|good)_?(until|through)')
    if checks:
        return result(PASS, checks)
    xcals = ctx.grep('\\bexchange_calendars\\b')
    if xcals and (not hand):
        return result(PASS, xcals, 'exchange_calendars raises an error for dates outside its range; make sure that error stops trading and alerts, instead of being caught and ignored.')
    broker_cal = ctx.grep('/v\\d/calendar|/v\\d/clock|get_calendar\\(|get_clock\\(|GetCalendarRequest|markets/calendar|markets/clock|pandas_market_calendars|get_market_hours')
    if hand and broker_cal:
        return result(WARN, hand[:2] + broker_cal[:1], LOW_CONF + 'a hand-typed date list was found next to a broker or library calendar; check whether the list alone can decide a trading day.')
    if hand:
        return result(FAIL, hand, "A hand-typed holiday/date list with no 'calendar does not cover today' error.")
    if lib:
        return result(WARN, lib, 'A calendar library is used, but no error for dates it does not cover was found (some libraries raise on their own; check what yours does past its last date).')
    return result(UNKNOWN, [], 'No trading calendar recognised.')

def d_clock(ctx: Ctx):
    tzaware = ctx.grep('America/New_York|US/Eastern|America/Chicago|US/Central|ZoneInfo\\(|pytz\\.timezone\\(|tz\\.gettz\\(|dateutil\\.tz|tz_convert\\(|tz_localize\\(')
    naive = []
    stamps = set()
    for sf, n in ctx.nodes():
        if isinstance(n, ast.Attribute) and n.attr in ('strftime', 'isoformat', 'timestamp') and isinstance(n.value, ast.Call):
            stamps.add(id(n.value))
        elif isinstance(n, ast.FormattedValue) and n.format_spec is not None and isinstance(n.value, ast.Call):
            stamps.add(id(n.value))
    for sf, n in ctx.calls():
        if id(n) in stamps or NONLIVE_RE.search(sf.rel):
            continue
        d = dotted(n.func)
        if d.endswith('datetime.now'):
            if not n.args and (not any((k.arg in ('tz', 'tzinfo') for k in n.keywords))):
                naive.append(sf.ev(n.lineno, 'naive local time'))
        elif d.endswith('datetime.today') or d in ('time.localtime', 'localtime', 'time.mktime'):
            naive.append(sf.ev(n.lineno, 'naive local time'))
    utc_only = ctx.grep('utcnow\\(|timezone\\.utc|tz=timezone\\.utc|\\bUTC\\b')
    if tzaware and (not naive):
        return result(PASS, tzaware)
    if tzaware and naive:
        return result(WARN, naive, '%d naive local-time call(s) next to time-zone-aware code; check none of them drives market hours.' % len(naive))
    if naive:
        return result(FAIL, naive, 'Times use naive server-local time and no New York time zone was found.')
    if utc_only:
        return result(WARN, utc_only, 'UTC is used but no New York time zone; fixed UTC market hours break at every DST change.')
    return result(UNKNOWN, [], 'No time handling recognised.')

def d_watchdog(ctx: Ctx):
    hb = ctx.grep('(?i)heartbeat|sd_notify|notify\\(\\s*[\'\\"]WATCHDOG|last_?alive|alive_?file', files=ctx.sources + ctx.aux)
    ext = ctx.file_names('(?i)watchdog|healthcheck|monitor') + ctx.grep('(?i)WatchdogSec|HEALTHCHECK|healthchecks\\.io|hc-ping|uptime|watchdog', files=ctx.aux) + ctx.grep_names('(?i)watchdog')
    if hb and ext:
        return result(PASS, hb[:1] + ext[:2])
    if hb or ext:
        return result(WARN, hb + ext, 'Found %s but no %s.' % ('a heartbeat' if hb else 'a watchdog', 'external watchdog reading it' if hb else 'heartbeat written by the bot'))
    if not ctx.has_orders and (not ctx.brokers):
        return result(UNKNOWN, [], 'No watchdog found, but no order or broker code was recognised either (no live trading layer?); add one before this bot runs unattended.')
    return result(FAIL, [], 'No heartbeat or external watchdog found (Restart=always alone does not catch a freeze).')

def d_alerts(ctx: Ctx):
    chan = ctx.grep('(?i)api\\.telegram\\.org|telegram|discord(app)?\\.com/api/webhooks|discord_?webhook|hooks\\.slack\\.com|slack_sdk|slack_?webhook|pushover|ntfy|twilio|smtplib|sendgrid|mailgun|pagerduty|opsgenie|apprise|pushbullet|gotify|webhook_?url|alert_?webhook|ses\\.send|sns\\.publish', files=ctx.sources + ctx.aux)
    func = ctx.grep_names('(?i)^(send_?)?alert|^notify|^page_?(me|user)')
    if chan:
        return result(PASS, chan, 'An alert channel exists; send a test alert each morning to prove the path works.')
    injected = ctx.grep('(?i)\\bAlert\\s*=\\s*Callable|\\balert\\s*:\\s*(Alert|Callable)') + [e for e in ctx.grep_names('(?i)^(alert|notify|alert_fn|on_alert)$') if 'def ' in e['snippet']]
    if injected:
        return result(UNKNOWN, injected, 'Alerts are passed in as a function, so where they are delivered is decided outside the scanned code; check they reach a phone or chat.')
    if func:
        return result(WARN, func, 'An alert function exists, but no delivery channel (push, chat, SMS, email) was found; it may only write to the log.')
    if not ctx.has_orders and (not ctx.brokers):
        return result(UNKNOWN, [], 'No alert channel found, but no order or broker code was recognised either (no live trading layer?); add alerts before this bot sends orders.')
    return result(FAIL, [], 'No alert channel that reaches a person was found.')

def d_disk(ctx: Ctx):
    rot = ctx.grep('RotatingFileHandler|TimedRotatingFileHandler|WatchedFileHandler|rotation\\s*=|disk_usage\\(|statvfs\\(|psutil\\.disk', files=ctx.sources) + ctx.grep('(?i)logrotate|\\brotate\\s+\\d+|SystemMaxUse|max-size', files=ctx.aux) + ctx.file_names('(?i)logrotate')
    filelog = ctx.grep('\\bFileHandler\\(|basicConfig\\([^)]*filename|open\\([^)]*\\.log[\'\\"]|logger\\.add\\(|open\\([^)]*log_?(file|path)')
    if rot:
        return result(PASS, rot)
    if filelog:
        return result(FAIL, filelog, 'Logs are written to files with no rotation or disk check found.')
    return result(UNKNOWN, [], 'No log files recognised (stdout under systemd/journald is rotated for you); check that something alerts before the disk fills.')
SECRET_NAME_RE = '(?i)^(api_?key|apikey|api_?secret|secret(_?key)?|client_?secret|access_?token|refresh_?token|auth_?token|token|password|passwd|private_?key|key_?id|account_?(id|number)|headers?)$'

def d_secrets(ctx: Ctx):
    hard = []
    rx = re.compile('(?i)\\b(\\w*(?:api_?key|apikey|secret|token|password|passwd|access_?key|key_?id|private_?key))\\b[\'\\"]?\\s*[:=]\\s*[rbu]?[\'\\"]([^\'\\"\\s]{16,})[\'\\"]')
    for sf in ctx.all_sources:
        for m in rx.finditer(sf.code):
            val = m.group(2).lower()
            if re.search('your|xxx|example|changeme|placeholder|<|\\{|\\$|dummy|test|fake|^https?:|[()]|^\\+', val):
                continue
            hard.append(sf.ev(sf.line_of(m.start()), 'secret-looking value in source (redacted)'))
    for sf in ctx.all_sources:
        for m in re.finditer('\\b(AKIA[0-9A-Z]{16}|PK[A-Z0-9]{18})\\b', sf.code):
            hard.append(sf.ev(sf.line_of(m.start()), 'key-id-looking value in source (redacted)'))
    logged = []
    for sf, n in ctx.calls():
        cn = call_name(n)
        if cn == 'print' or (isinstance(n.func, ast.Attribute) and cn in ('debug', 'info', 'warning', 'warn', 'error', 'exception', 'critical', 'log')):
            masked = {id(y) for a in list(n.args) + [k.value for k in n.keywords] for c in ast.walk(a) if isinstance(c, ast.Call) and re.search('(?i)replace|redact|mask|scrub|sanitiz', call_name(c)) for y in ast.walk(c) if y is not c.func and (not (isinstance(c.func, ast.Attribute) and y is c.func.value))}
            for a in list(n.args) + [k.value for k in n.keywords]:
                for x in ast.walk(a):
                    if id(x) in masked:
                        continue
                    nm = x.id if isinstance(x, ast.Name) else x.attr if isinstance(x, ast.Attribute) else None
                    if nm and re.match(SECRET_NAME_RE, nm) and (not re.match('(?i)^account', nm)):
                        logged.append(sf.ev(n.lineno, 'a key/token/header variable is logged'))
                        break
    env = ctx.grep('os\\.environ|os\\.getenv|getenv\\(|dotenv|load_dotenv|keyring|SecretsManager|secrets\\.toml')
    if hard:
        return result(FAIL, hard, 'Secrets appear to be hard-coded in source files.')
    if logged:
        return result(WARN, logged, 'A variable named like a key, token or headers is passed to a log/print call.')
    if env:
        return result(PASS, env[:1], 'Keys come from the environment or a secrets file; still filter broker error messages that may echo headers.')
    return result(PASS, [], 'No hard-coded or logged keys found (no key handling in the scanned code at all; check wherever the broker client is created).')

def d_config(ctx: Ctx):
    hashed = ctx.grep('(?i)(config|settings|params|cfg)\\w*_?(hash|digest|fingerprint)|(hash|digest|fingerprint)\\w*_?(config|settings|params|cfg)|hashlib\\.\\w+\\([^)]*(config|settings|params|cfg)')
    logged = []
    for sf, n in ctx.calls():
        cn = call_name(n)
        if cn == 'print' or (isinstance(n.func, ast.Attribute) and cn in ('debug', 'info', 'warning', 'log')):
            for a in n.args:
                if any((re.search('(?i)^(config|settings|cfg|params|conf)$|\\b(config|settings)\\b', s) for s in names_in(a))):
                    logged.append(sf.ev(n.lineno))
                    break
    if hashed:
        return result(PASS, hashed)
    if logged:
        return result(WARN, logged, 'Settings are logged, but no hash/fingerprint of them was found to compare with what you tested.')
    return result(FAIL, [], 'The active settings are not logged at startup (no settings log or hash found).')

def d_kill(ctx: Ctx):
    loss = ctx.grep('(?i)max_?daily_?loss|daily_?loss|loss_?guard|loss_?limit|max_?loss_?(per_?)?day|daily_?stop|max_?drawdown|day_?pnl|daily_?pnl|max_?trades|trades_?per_?day|max_?daily_?trades|trades_?today')
    kill = ctx.grep('(?i)kill_?switch|kill_?file|halt_?file|stop_?file|pause_?file|trading_?enabled|entries_?(enabled|blocked|halted)|block_?entries|halt_?entries|\\bKILL\\b|\\.kill[\'\\"]|STOP_TRADING|disable_?trading|\\bis_?halted\\b|halt_?(file|flag|path)|(?-i:[\'\\"]HALT[\'\\"])')
    gate = ctx.grep_names('(?i)^(can_open|can_enter|can_trade|entries_allowed|allow_entr\\w*|may_open|entry_allowed|ok_to_open|safe_to_open\\w*)$')
    if loss and kill:
        return result(PASS, loss[:1] + kill[:1], 'Make sure both block new entries only, never exits.')
    if loss and gate:
        return result(PASS, loss[:1] + gate[:1], 'A loss limit gates new entries. A manual kill-switch file that blocks entries (never exits) is a cheap addition.')
    if loss or kill:
        return result(WARN, loss + kill, 'Found %s but no %s.' % ('a loss/trade limit' if loss else 'a kill switch', 'kill switch' if loss else 'daily loss limit'))
    if not ctx.has_orders:
        return result(UNKNOWN, [], 'No order code recognised.')
    return result(FAIL, [], 'No daily loss limit, trade cap or kill switch found.')

def d_dry_run(ctx: Ctx):
    dry = ctx.grep('(?i)dry_?run|dryrun|simulate_?only|no_?orders|send_?orders\\s*=\\s*False|LIVE_?TRADING\\s*=\\s*False')
    if not dry:
        dry = ctx.grep_names('(?i)^(paper|sim|simulated|dry|local)_?broker$')
    paper = ctx.grep('(?i)paper\\s*=\\s*(True|1)\\b|paper_?trading|paper-api|\\bsandbox')
    if dry:
        return result(PASS, dry)
    if paper:
        return result(WARN, paper, 'A paper/sandbox account switch was found; a dry-run flag that sends no orders at all (with live data) is also worth having.')
    if not ctx.has_orders:
        return result(UNKNOWN, [], 'No order code recognised.')
    return result(FAIL, [], 'No dry-run mode found.')

def d_mock_tests(ctx: Ctx):
    if not ctx.tests:
        return result(FAIL, [], 'No test files found (tests/, test_*.py or *_test.py).')
    mock = ctx.grep('(?i)fake_?broker|mock_?broker|stub_?broker|dummy_?broker|paper_?broker|unittest\\.mock|MagicMock|\\bMock\\(|monkeypatch|requests_mock|responses\\.|respx', files=ctx.tests)
    fail = ctx.grep('(?i)\\b429\\b|\\b401\\b|\\b403\\b|partial|empty|timeout|reject|disconnect|half_?day|stale', files=ctx.tests)
    first = [{'file': ctx.tests[0].rel, 'line': 1, 'snippet': '(test file)'}]
    if mock and fail:
        return result(PASS, mock[:1] + fail[:2])
    if mock:
        return result(WARN, mock, 'Tests use a mock, but none seem to simulate broker failures (429, 401, partial fill, empty positions).')
    return result(WARN, first, '%d test file(s) found, but no mock/fake broker.' % len(ctx.tests))
CLEANUP_FN_RE = re.compile('(?i)^(close|__del__|__exit__|__aexit__|cleanup|clean_up|shutdown|teardown|stop|disconnect|dispose|release|_?close_\\w*|on_exit|\\w*heartbeat\\w*|_?beat)$')
CRITICAL_CALL_RE = re.compile('(?i)order|position|exit|submit|cancel|fill|balance|account|connect|login|auth|save|write|dump|persist|alert|notify|send|flatten|liquidat|reconcil')
LOG_CALL_RE = re.compile('(?i)^(self\\.)?(_?log(ger|ging)?|print|f|fh|fp|out|stream|sys\\.std(out|err))(\\.|$)')
NOTIFY_CALL_RE = re.compile('(?i)notif|alert|telegram|slack|discord|e?mail|smtp|sms|push|webhook|ntfy|pushover|post_?message|send_?message|tell|page')
ORDER_CALL_RE = re.compile('(?i)^(cancel_?(order|all|all_orders|orders)|replace_?order|modify_?order|close_?positions?|close_?all_?positions|liquidate\\w*|flatten\\w*)$')
SAVE_CALL_RE = re.compile('(?i)^(save|persist|write|dump|store|record)_?(position|state|trade|fill|order)s?\\w*$|^save_?state$|^persist$')
EXIT_CALLS = ('sys.exit', 'exit', 'quit', 'os._exit', 'os.abort')

def _order_call(c: ast.AST) -> bool:
    return isinstance(c, ast.Call) and (not _record_close_call(c)) and (_is_send(c) or bool(ORDER_CALL_RE.match(call_name(c))))

def _silent_body(h: ast.ExceptHandler) -> bool:
    body = [st for st in h.body if not (isinstance(st, ast.Expr) and isinstance(getattr(st, 'value', None), ast.Constant))]
    if not body:
        return True
    return all((isinstance(st, (ast.Pass, ast.Continue)) or (isinstance(st, ast.Assign) and is_empty_literal(st.value)) for st in body))

def _log_only_body(h: ast.ExceptHandler) -> bool:
    body = [st for st in h.body if not (isinstance(st, ast.Expr) and isinstance(getattr(st, 'value', None), ast.Constant))]
    if not body:
        return False
    for st in body:
        if isinstance(st, (ast.Pass, ast.Continue, ast.Break, ast.Assign, ast.AugAssign, ast.AnnAssign)):
            continue
        if isinstance(st, ast.Return):
            continue
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
            d = dotted(st.value.func)
            if LOUD_CALL_RE.search(call_name(st.value)) or NOTIFY_CALL_RE.search(d) or d in EXIT_CALLS:
                return False
            if _order_call(st.value):
                return False
            continue
        return False
    return True

def _later_handles(after: List[ast.stmt]) -> bool:
    for st in after:
        for c in ast.walk(st):
            if isinstance(c, ast.Raise):
                return True
            if isinstance(c, ast.Call) and (LOUD_CALL_RE.search(call_name(c)) or NOTIFY_CALL_RE.search(call_name(c))):
                return True
            if isinstance(c, ast.Call) and dotted(c.func) in EXIT_CALLS and (not (c.args and isinstance(c.args[0], ast.Constant) and (c.args[0].value in (0, None)))):
                return True
    return False
TRIVIAL_CALL_RE = re.compile('(?i)^(print|sleep|collect|debug|info|warning|warn|error|exception|log|flush|write)$')

def _moves_on(h: ast.ExceptHandler, after: List[ast.stmt], owner: ast.AST) -> bool:
    if any((isinstance(x, (ast.Return, ast.Continue, ast.Break)) for x in ast.walk(h))):
        return True
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.For, ast.While, ast.AsyncFor)):
        return False
    return all((isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and (TRIVIAL_CALL_RE.match(call_name(st.value)) or (dotted(st.value.func) in EXIT_CALLS and st.value.args and isinstance(st.value.args[0], ast.Constant) and (st.value.args[0].value == 0))) for st in after))

def _records_error(h: ast.ExceptHandler) -> bool:
    if not h.name:
        return False
    for st in h.body:
        if isinstance(st, (ast.Assign, ast.AugAssign)) and any((isinstance(x, ast.Name) and x.id == h.name for x in ast.walk(st.value))):
            return True
    return False

def d_swallowed(ctx: Ctx):
    bad, minor = ([], [])
    for sf in ctx.sources:
        if sf.tree is None:
            continue
        if REPORT_RE.search(sf.rel.rsplit('/', 1)[-1]) or re.search('(?i)(^|/)(web|ui|gui|dashboard)s?/', sf.rel):
            continue
        for owner in ast.walk(sf.tree):
            for attr in ('body', 'orelse', 'finalbody'):
                block = getattr(owner, attr, None)
                if not (isinstance(block, list) and block and isinstance(block[0], ast.stmt)):
                    continue
                for i, t in enumerate(block):
                    if not isinstance(t, ast.Try):
                        continue
                    fn = ctx.enclosing_fn(sf.rel, t.lineno)
                    if CLEANUP_FN_RE.match(fn[2] if fn else ''):
                        continue
                    calls = [c for st in t.body for c in ast.walk(st) if isinstance(c, ast.Call)]
                    crit = [c for c in calls if CRITICAL_CALL_RE.search(dotted(c.func)) and (not LOG_CALL_RE.match(dotted(c.func))) and (not NOTIFY_CALL_RE.search(dotted(c.func)))]
                    notify_only = not crit and any((NOTIFY_CALL_RE.search(dotted(c.func)) for c in calls))
                    order = any((_order_call(c) for c in calls))
                    save = any((SAVE_CALL_RE.match(call_name(c)) for c in calls))
                    later = _later_handles(block[i + 1:])
                    for h in t.handlers:
                        if not broad_handler(h) or handler_exits(h) or _handler_is_loud(h):
                            continue
                        if _silent_body(h):
                            if later:
                                continue
                            if crit:
                                bad.append(sf.ev(h.lineno, 'broad except that does nothing around a broker/state call'))
                            elif not notify_only:
                                minor.append(sf.ev(h.lineno, 'broad except that does nothing'))
                        elif _log_only_body(h) and (not later) and _moves_on(h, block[i + 1:], owner):
                            if order and _records_error(h):
                                minor.append(sf.ev(h.lineno, 'an order error is logged and stored, then the bot moves on'))
                            elif order:
                                bad.append(sf.ev(h.lineno, 'an order/broker error is only logged, then the bot moves on'))
                            elif save:
                                minor.append(sf.ev(h.lineno, 'a failure to save position state is only logged'))
    if bad:
        return result(FAIL, bad + minor, '%d broad `except` block(s) swallow errors around broker, order or state calls (nothing, or only a log line)%s.' % (len(bad), ', plus %d elsewhere' % len(minor) if minor else ''))
    if minor:
        return result(WARN, minor, '%d broad `except` block(s) silently ignore errors (not around obvious broker or order calls; check each one).' % len(minor))
    if not ctx.sources or all((sf.tree is None for sf in ctx.sources)):
        return result(UNKNOWN, [], 'No parsable source.')
    return result(PASS, [], 'No silent broad except blocks found.')
EXPIRY_NAME_RE = re.compile('(?i)dte|days_?to_?exp|days_?left|expir|exp_?date|expiry')
CLOSE_CALL_RE = re.compile('(?i)close|roll|exit|flatten|sell|buy_?to_?close|liquidat|unwind')

def d_expiry_mgmt(ctx: Ctx):
    good = []
    for sf, n in ctx.nodes():
        if isinstance(n, ast.If) and isinstance(n.test, (ast.Compare, ast.BoolOp)):
            if not any((EXPIRY_NAME_RE.search(x) for x in names_in(n.test) if re.match('^\\w+$', x))):
                continue
            body_calls = [call_name(c) for s in n.body for c in ast.walk(s) if isinstance(c, ast.Call)]
            if any((CLOSE_CALL_RE.search(cn) for cn in body_calls)):
                good.append(sf.ev(n.lineno))
    named = ctx.grep_names('(?i)roll_?(over|out|position|option|before)|close_?before_?expir|exit_?dte|close_?dte|days_?before_?expir|expiry_?(exit|guard|check)|manage_?expir')
    if good:
        return result(PASS, good + named)
    if named:
        return result(WARN, named, 'Expiry/roll handling is named in the code, but no check that compares expiration with today and then closes or rolls was recognised.')
    return result(FAIL, [], 'No code was found that closes or rolls options before their expiration day.')

def d_assignment(ctx: Ctx):
    assign = ctx.grep('(?i)assign(ed|ment)|exercis(e|ed)|\\bex_?div|ex_?dividend|unexpected_?(stock|share|equity)|unknown_?position|foreign_?position|not_?ours|untracked_?position')
    stock_check = ctx.grep('(?i)asset_?class\\s*==\\s*[\'\\"](us_)?equity|secType\\s*==\\s*[\'\\"]STK|instrument_?type\\s*==\\s*[\'\\"](equity|stock)|asset_?type\\s*==\\s*[\'\\"](equity|stock)')
    if assign:
        return result(PASS, assign + stock_check)
    if stock_check:
        return result(WARN, stock_check, 'Stock positions are inspected, but no assignment/exercise handling was named; check that unexpected shares raise an alert.')
    return result(FAIL, ctx.short_ev[:2], 'Short options are traded, but nothing detects early assignment (shares appearing in the account).')

def d_adjusted(ctx: Ctx):
    good = ctx.grep('(?i)multiplier|deliverable|adjusted|non_?standard|corporate_?action|\\bsplits?\\b|contract_?size|shares_?per_?contract')
    hard100 = []
    for sf, n in ctx.nodes():
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult):
            for side in (n.left, n.right):
                if isinstance(side, ast.Constant) and side.value == 100:
                    other = n.right if side is n.left else n.left
                    if any((re.search('(?i)price|premium|qty|quantity|contracts|cost|pnl|mid|fill|credit|debit', x) for x in names_in(other))):
                        hard100.append(sf.ev(n.lineno, 'fixed x100 contract multiplier'))
    if good and (not hard100):
        return result(PASS, good)
    if hard100:
        return result(WARN, hard100 + good[:1], 'A fixed x100 multiplier is used; adjusted contracts after a split can have a different deliverable.')
    return result(UNKNOWN, [], 'No contract-multiplier handling recognised either way; check how adjusted contracts would be treated.')

def d_overnight(ctx: Ctx):
    reconcile = ctx.grep_names('(?i)reconcil|sync_?(with_)?broker|sync_?positions|compare_?positions|verify_?positions|check_?positions')
    daily = ctx.grep('(?i)pre_?market|premarket|morning|start_?of_?day|\\bsod\\b|daily_?(start|reconcile|check|routine)|before_?(the_)?open|on_?(market_)?open|new_?(trading_)?day|day_?start|session_?start|is_?new_?day', files=ctx.sources + ctx.aux)
    if reconcile and daily:
        return result(PASS, reconcile[:2] + daily[:1])
    if reconcile:
        return result(WARN, reconcile, 'Positions are reconciled, but no daily (pre-open) re-check was found; a bot that runs for days without restarting needs one every morning.')
    return result(FAIL, daily[:1], 'No reconcile of overnight positions against the broker was found.')
DETECTORS: Dict[str, Callable[[Ctx], Tuple[str, List[dict], str]]] = {'expiry-mgmt': d_expiry_mgmt, 'assignment': d_assignment, 'adjusted-contracts': d_adjusted, 'overnight-reconcile': d_overnight, 'broker-start': d_broker_start, 'restart': d_restart, 'client-ids': d_client_ids, 'exit-confirm': d_exit_confirm, 'backoff': d_backoff, 'phantom': d_phantom, 'flat-check': d_flat_check, 'half-days': d_half_days, 'calendar-end': d_calendar_end, 'clock': d_clock, 'watchdog': d_watchdog, 'alerts': d_alerts, 'disk': d_disk, 'secrets': d_secrets, 'config': d_config, 'kill': d_kill, 'dry-run': d_dry_run, 'mock-tests': d_mock_tests, 'swallowed-errors': d_swallowed}

def scan_files(files: Dict[str, str], skipped: Optional[List[dict]]=None) -> dict:
    skipped = list(skipped or [])
    norm = {_norm(k): v for k, v in files.items()}
    venv_prefixes = [p[:-len('pyvenv.cfg')] for p in norm if p.endswith('pyvenv.cfg')]
    sources, tests, aux = ([], [], [])
    for rel in sorted(norm):
        text = norm[rel]
        kind = classify(rel, venv_prefixes)
        if kind == 'ignore':
            continue
        if not isinstance(text, str):
            try:
                text = text.decode('utf-8', 'replace')
            except Exception:
                skipped.append({'file': rel, 'reason': 'not text'})
                continue
        if len(text) > MAX_FILE_BYTES:
            skipped.append({'file': rel, 'reason': 'over 2 MB'})
            continue
        sf = SourceFile(rel, text) if kind != 'aux' else _aux_file(rel, text)
        {'source': sources, 'test': tests, 'aux': aux}[kind].append(sf)
    ctx = Ctx(sources, tests, aux)
    checks = []
    for cid, n, title, sev, why, fix in CHECKS:
        try:
            na = ctx.not_applicable(cid) if sources else ''
            if na:
                status, evidence, note = (NA, [], na)
            elif cid in LIVE_CHECKS and ctx.no_live_orders:
                status, evidence, note = (UNKNOWN, [], NO_LIVE_NOTE + ' Broker code is present, but no reachable order-sending call to a real broker was found outside tests, research files and simulated or stub brokers, so this live-trading check was not judged.')
            else:
                status, evidence, note = DETECTORS[cid](ctx)
        except Exception as e:
            status, evidence, note = (UNKNOWN, [], 'Detector error (%s); check manually.' % e.__class__.__name__)
        if not sources:
            status, evidence, note = (UNKNOWN, [], 'No Python source files found.')
        hint = _broker_hint(cid, ctx.brokers)
        raw = status
        status, note, gated = gate(cid, status, evidence, note, ctx.bot_kind if sources else 'unknown', ctx.order_gate if sources else '')
        checks.append({'id': cid, 'n': n, 'title': title, 'problem': PROBLEM.get(cid, title), 'severity': sev, 'status': status, 'raw_status': raw, 'gated': gated, 'label': LABEL[status], 'why': why, 'fix': fix + (' ' + hint if hint else ''), 'evidence': evidence, 'note': note, 'extra': n == 0})
    counts = {s: sum((1 for c in checks if c['status'] == s)) for s in (FAIL, WARN, PASS, UNKNOWN, NA)}
    counts['critical_fail'] = sum((1 for c in checks if c['status'] == FAIL and c['severity'] == 'critical'))
    counts['applicable'] = sum((1 for c in checks if c['status'] != NA))
    notes = []
    if sources and ctx.bot_kind not in OPTIONS_KINDS:
        notes.append(NON_OPTIONS_NOTE)
    if sources and ctx.no_live_orders:
        notes.append(NO_LIVE_NOTE)
    elif sources and ctx.no_order_code:
        notes.append(NO_ORDER_NOTE)
    if sources and ctx.nonlive_skipped:
        notes.append('%d research/backtest/replay/infrastructure file(s) were not used as evidence for the live-trading checks.' % ctx.nonlive_skipped)
    notes.append(CONFIDENCE_NOTE)
    return {'notes': notes, 'no_live_orders': bool(sources) and ctx.no_live_orders, 'tool': 'trading-bot-checker', 'version': __version__, 'disclaimer': DISCLAIMER, 'files_scanned': len(sources), 'test_files': len(tests), 'tests_found': bool(tests), 'config_files': len(aux), 'brokers': ctx.brokers, 'profile': ctx.profile(), 'bot_kind': ctx.bot_kind if sources else 'unknown', 'bot_kind_evidence': (ctx.bot_kind_ev if sources else [])[:3], 'score': safety_score(checks) if sources else 0, 'score_method': 'Weighted share of applicable checks: critical x3, high x2, medium x1; PASS counts 1, WARN and UNKNOWN count half, FAIL counts 0; N/A checks are left out. Rounded down.', 'syntax_errors': [{'file': sf.rel, 'error': sf.error} for sf in sources if sf.error], 'skipped': skipped, 'summary': counts, 'checks': checks, 'manual': [{'id': i, 'n': n, 'title': t, 'severity': s, 'url': CHECKER_URL} for i, n, t, s in MANUAL], 'checker_url': CHECKER_URL, 'footer': FOOTER}

def safety_score(checks: List[dict]) -> int:
    num = den = 0.0
    for c in checks:
        if c['status'] == NA:
            continue
        w = SEV_WEIGHT[c['severity']]
        den += w
        num += w * STATUS_CREDIT[c['status']]
    return int(100 * num / den) if den else 0

def summarize(res: dict) -> dict:
    issues = [c for c in res['checks'] if c['status'] in (FAIL, WARN)]
    out = {'score': res['score'], 'total': len(issues), 'critical': sum((1 for c in issues if c['severity'] == 'critical')), 'high': sum((1 for c in issues if c['severity'] == 'high')), 'medium': sum((1 for c in issues if c['severity'] == 'medium')), 'fail': sum((1 for c in issues if c['status'] == FAIL)), 'unknown': res['summary'][UNKNOWN], 'not_applicable': res['summary'][NA], 'checks_run': res['summary']['applicable'], 'files_scanned': res['files_scanned'], 'disclaimer': res['disclaimer'], 'teaser': None}

    def has_line(c):
        return any((e.get('file') and e.get('line') and (e.get('snippet') != '(file name)') for e in c['evidence']))
    ranked = sorted(issues, key=lambda c: (STATUS_ORDER[c['status']], SEV_ORDER[c['severity']], 0 if has_line(c) else 1, c['n'] or 99))
    if ranked:
        t = ranked[0]
        ev = next((e for e in t['evidence'] if e.get('line') and e.get('snippet') != '(file name)'), t['evidence'][0] if t['evidence'] else {})
        out['teaser'] = {'id': t['id'], 'title': t['title'], 'problem': t.get('problem', t['title']), 'severity': t['severity'], 'status': t['status'], 'file': ev.get('file'), 'line': ev.get('line')}
    return out

def render_summary(summ: dict) -> str:
    L = [DISCLAIMER, '', 'Safety score: %d/100 (%d checks applied, %d files)' % (summ['score'], summ['checks_run'], summ['files_scanned']), 'Issues found: %d (critical %d, high %d, medium %d); could not verify: %d' % (summ['total'], summ['critical'], summ['high'], summ['medium'], summ['unknown'])]
    t = summ['teaser']
    if t:
        loc = ' at %s:%s' % (t['file'], t['line']) if t.get('file') else ''
        L.append('Top finding: [%s] %s%s' % (t['severity'], t.get('problem', t['title']), loc))
    return '\n'.join(L)

def _aux_file(rel: str, text: str) -> SourceFile:
    sf = SourceFile.__new__(SourceFile)
    sf.rel, sf.text, sf.lines, sf.tree, sf.error = (rel, text, text.splitlines(), None, None)
    sf.code = '\n'.join(('' if ln.lstrip().startswith(('#', ';')) else ln for ln in text.split('\n')))
    sf._starts = [0] + [m.end() for m in re.finditer('\n', sf.code)]
    return sf

def _broker_hint(cid: str, brokers: List[str]) -> str:
    table = BROKER_FIX.get(cid)
    if not table:
        return ''
    hints = [table[b] for b in brokers if b in table]
    if not hints and '_other' in table and brokers:
        hints = [table['_other']]
    return ' '.join(hints)

def _sorted_checks(res: dict) -> List[dict]:
    return sorted(res['checks'], key=lambda c: (STATUS_ORDER[c['status']], SEV_ORDER[c['severity']], c['n'] or 99))

def _shown_title(c: dict) -> str:
    return c.get('problem', c['title']) if c['status'] in (FAIL, WARN) else c['title']

def _profile_text(p: dict) -> str:
    parts = ['options' if p['options'] else 'no options detected (stock bot?)']
    if p['same_day_expiry']:
        parts.append('same-day expiry (0DTE)')
    if p['multi_day']:
        parts.append('multi-day holding')
    if p['short_options']:
        parts.append('short options')
    if p['end_of_day_flatten']:
        parts.append('end-of-day flatten')
    return ', '.join(parts)

def render_markdown(res: dict) -> str:
    s = res['summary']
    L = ['# Trading Bot Checker report', '', '> ' + res['disclaimer'], '', '- Python files scanned: %d (tests: %d, config/service files: %d)' % (res['files_scanned'], res['test_files'], res['config_files']), '- Brokers detected: %s' % (', '.join(res['brokers']) or 'none recognised'), '- Tests found: %s' % ('yes' if res['tests_found'] else 'no'), '- Bot profile (detected): %s' % _profile_text(res['profile']), '- Safety score: %d/100 (%s)' % (res['score'], res['score_method']), '- Result: %d likely gaps (%d critical), %d to check, %d look OK, %d could not be verified, %d do not apply' % (s[FAIL], s['critical_fail'], s[WARN], s[PASS], s[UNKNOWN], s[NA])]
    L += ['- Note: ' + n for n in res.get('notes', [])] + ['']
    if res['syntax_errors']:
        L.append('- Files that could not be parsed (scanned as plain text): ' + ', '.join(('%s (%s)' % (e['file'], e['error']) for e in res['syntax_errors'])))
    if res['skipped']:
        L.append('- Skipped: ' + ', '.join(('%s (%s)' % (e['file'], e['reason']) for e in res['skipped'][:20])))
    L += ['', '| Status | Severity | Check |', '|---|---|---|']
    for c in _sorted_checks(res):
        L.append('| %s | %s | %s%s |' % (c['status'], c['severity'], '#%d ' % c['n'] if c['n'] else '(extra) ', _shown_title(c)))
    L.append('')
    for c in _sorted_checks(res):
        if c['status'] == NA:
            L += ['## N/A: %s' % c['title'], '', c['note'], '']
            continue
        L += ['## %s: %s' % (c['status'], _shown_title(c)), '', 'Severity: %s. Check id: `%s`%s. Status: %s.' % (c['severity'], c['id'], ', checker #%d' % c['n'] if c['n'] else ' (extra, not in the 26 questions)', c['label']), '']
        if c['note']:
            L += [c['note'], '']
        for e in c['evidence']:
            L.append('- `%s:%d` `%s`%s' % (e['file'], e['line'], e['snippet'].replace('`', "'"), ' (%s)' % e['note'] if e.get('note') else ''))
        if c['evidence']:
            L.append('')
        L += ['Why: ' + c['why'], ''] + (['Fix: ' + c['fix'], ''] if c['fix'].strip() else [])
    L += ['## Not checked by this scan (answer manually)', '', 'Static analysis cannot judge these. Answer them at %s' % res['checker_url'], '']
    for m in res['manual']:
        L.append('- #%d %s (%s)' % (m['n'], m['title'], m['severity']))
    L += ['', '---', '', 'This is a static read of your code: nothing was run, imported or sent anywhere. It does not review strategy and is not trading advice.', '']
    L += res['footer']
    return '\n'.join(L) + '\n'
COLORS = {FAIL: '\x1b[31m', WARN: '\x1b[33m', PASS: '\x1b[32m', UNKNOWN: '\x1b[36m', NA: '\x1b[2m', 'bold': '\x1b[1m', 'dim': '\x1b[2m', 'end': '\x1b[0m'}

def render_terminal(res: dict, color: bool=True) -> str:

    def c(k, s):
        return COLORS[k] + s + COLORS['end'] if color else s
    s = res['summary']
    L = [c('bold', DISCLAIMER), '', 'Scanned %d Python files, %d test files, %d config files. Brokers: %s. Tests found: %s.' % (res['files_scanned'], res['test_files'], res['config_files'], ', '.join(res['brokers']) or 'none', 'yes' if res['tests_found'] else 'no'), 'Detected: %s.' % _profile_text(res['profile']), c('bold', 'Safety score: %d/100' % res['score'])]
    L += [c('bold', 'NOTE: ' + n) if n == NO_LIVE_NOTE else 'Note: ' + n for n in res.get('notes', [])] + ['']
    for ch in _sorted_checks(res):
        tag = '%-7s' % ch['status']
        L.append('%s %-8s %s' % (c(ch['status'], tag), ch['severity'], _shown_title(ch)))
        if ch['status'] == NA:
            L.append(c('dim', '                 ' + ch['note']))
        if ch['status'] in (FAIL, WARN):
            for e in ch['evidence'][:2]:
                L.append(c('dim', '                 %s:%d  %s' % (e['file'], e['line'], e['snippet'][:80])))
            txt = ch['fix'].strip() or ch['why']
            L.append('                 %s: ' % ('fix' if ch['fix'].strip() else 'why') + txt[:160] + ('...' if len(txt) > 160 else ''))
    L += ['', '%s %d   %s %d (critical %d)   %s %d   %s %d   N/A %d' % (c(PASS, 'PASS'), s[PASS], c(FAIL, 'FAIL'), s[FAIL], s['critical_fail'], c(WARN, 'WARN'), s[WARN], c(UNKNOWN, 'UNKNOWN'), s[UNKNOWN], s[NA]), 'Not checkable statically (%d): answer at %s' % (len(res['manual']), res['checker_url'])]
    if res['syntax_errors']:
        L.append('Could not parse: ' + ', '.join((e['file'] for e in res['syntax_errors'])))
    L += [''] + res['footer']
    return '\n'.join(L)

def collect_files(root: str) -> Tuple[Dict[str, str], List[dict]]:
    root_real = os.path.realpath(root)
    files: Dict[str, str] = {}
    skipped: List[dict] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if 'pyvenv.cfg' in filenames and os.path.realpath(dirpath) != root_real:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS and (not d.lower().endswith('.egg-info')) and (not os.path.islink(os.path.join(dirpath, d)))]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            if classify(rel) == 'ignore':
                continue
            real = os.path.realpath(full)
            if os.path.islink(full) and (not (real == root_real or real.startswith(root_real + os.sep))):
                skipped.append({'file': rel, 'reason': 'symlink outside the folder'})
                continue
            try:
                size = os.path.getsize(real)
            except OSError:
                skipped.append({'file': rel, 'reason': 'unreadable'})
                continue
            if size > MAX_FILE_BYTES:
                skipped.append({'file': rel, 'reason': 'over 2 MB'})
                continue
            try:
                with open(real, 'rb') as fh:
                    data = fh.read()
            except OSError:
                skipped.append({'file': rel, 'reason': 'unreadable'})
                continue
            if b'\x00' in data[:4096]:
                skipped.append({'file': rel, 'reason': 'binary'})
                continue
            files[rel] = data.decode('utf-8', 'replace')
    return (files, skipped)

def _emit(text: str) -> None:
    text += '\n'
    out = sys.stdout
    enc = (getattr(out, 'encoding', None) or '').lower().replace('-', '').replace('_', '')
    if enc in ('utf8', 'utf8sig'):
        out.write(text)
    elif hasattr(out, 'buffer'):
        out.flush()
        out.buffer.write(text.encode('utf-8', 'replace'))
        out.buffer.flush()
    else:
        try:
            out.write(text)
        except UnicodeEncodeError:
            out.write(text.encode('ascii', 'replace').decode('ascii'))

def main(argv: Optional[List[str]]=None) -> int:
    ap = argparse.ArgumentParser(prog='trading-bot-checker', description='Offline static safety scan of your own Python trading bot. Reads code only; never runs it; no network.')
    ap.add_argument('path', help="folder with your bot's source code")
    ap.add_argument('--json', action='store_true', help='print machine-readable JSON instead of the summary')
    ap.add_argument('--no-color', action='store_true', help='disable ANSI colors')
    ap.add_argument('--out', default='trading_bot_check_report.md', help='markdown report path (default: ./trading_bot_check_report.md)')
    ap.add_argument('--no-report', action='store_true', help='do not write the markdown report')
    ap.add_argument('--strict', action='store_true', help='exit with code 1 if any check is FAIL')
    ap.add_argument('--summary', action='store_true', help='print only the score, issue counts and the top finding (no fixes); with --json, print that summary as JSON')
    a = ap.parse_args(argv)
    if not os.path.isdir(a.path):
        print('Not a folder: %s' % a.path, file=sys.stderr)
        return 2
    files, skipped = collect_files(a.path)
    res = scan_files(files, skipped)
    res['path'] = os.path.abspath(a.path)
    if a.summary:
        summ = summarize(res)
        _emit(json.dumps(summ, indent=2, ensure_ascii=False) if a.json else render_summary(summ))
        return 1 if a.strict and res['summary'][FAIL] else 0
    if not a.no_report:
        try:
            with open(a.out, 'w', encoding='utf-8') as fh:
                fh.write(render_markdown(res))
            res['report'] = os.path.abspath(a.out)
        except OSError as e:
            print('Could not write report: %s' % e, file=sys.stderr)
    if a.json:
        _emit(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        color = not a.no_color and sys.stdout.isatty() and (os.environ.get('NO_COLOR') is None)
        if color and os.name == 'nt':
            os.system('')
        out = render_terminal(res, color)
        _emit(out)
        if res.get('report'):
            _emit('\nReport written to %s' % res['report'])
    return 1 if a.strict and res['summary'][FAIL] else 0
if __name__ == '__main__':
    sys.exit(main())
