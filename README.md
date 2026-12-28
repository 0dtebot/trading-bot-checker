# Trading Bot Checker

[![PyPI](https://img.shields.io/pypi/v/trading-bot-checker)](https://pypi.org/project/trading-bot-checker/) [![Tests](https://github.com/0dtebot/trading-bot-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/0dtebot/trading-bot-checker/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Offline safety scan for **your own Python trading bot**. It reads your code (it never runs it, imports it or sends it anywhere) and flags the failures that leave positions open or send orders twice:

- exits marked "closed" before the broker confirms the fill
- a hard-coded close time (15:45) that is still holding on a 1:00 PM ET half day
- an empty or failed positions read treated as "flat"
- no independent "am I flat?" check before the close
- orders without a unique client order ID (a retry can send the same order twice)
- `except: pass` around order calls and broker reads
- restarts that don't reconcile with the broker, retries without backoff, alerts that only go to a log file

You never send us or anyone else your code: the scan runs entirely on your computer, offline.

It is not a scam checker and it does not judge your strategy.

## Install and run

```bash
pip install trading-bot-checker
trading-bot-checker path/to/your/bot
```

Try it on the deliberately broken example in this repo: `trading-bot-checker examples/broken_bot`.

You get each check as FAIL / WARN / PASS / UNKNOWN / N/A with file and line, a safety score, and a Markdown report (`trading_bot_check_report.md`).

Options: `--json` (machine-readable), `--summary`, `--no-report`, `--out FILE`, `--strict` (exit code 1 on any FAIL, for CI).

From Python:

```python
from trading_bot_checker import scan_path
result = scan_path("path/to/your/bot")
for check in result["checks"]:
    print(check["status"], check["title"])
```

No dependencies, standard library only. Python 3.9+.

## Use it from your AI assistant

The same 26 checks are available to Claude, Cursor, ChatGPT and other MCP clients as a free remote MCP server, so your AI can review your bot with them:

```bash
claude mcp add --transport http 0dtebot https://mcp.0dtebot.com/mcp
```

Then ask: "check my trading bot". Setup for other clients: https://0dtebot.com/connect-your-ai

There is also an in-browser version (your code stays on your computer): https://0dtebot.com/trading-bot-checker

## What it checks

23 checks are automated: 18 of the 26 safety questions, plus 5 extra checks (errors swallowed silently, and 4 for options held for more than a day: expiration, early assignment, adjusted contracts, overnight reconcile). The other 8 questions can't be judged from static code and are listed for you to answer by hand. Critical checks: broker failure at startup, restart reconciliation, exit fill confirmation, empty position reads, independent flat check, half days, alerts. It is tuned for options bots (0DTE and multi-day) and recognizes the broker libraries of 7 brokers (Alpaca, Interactive Brokers, Tradier, Schwab, Webull, tastytrade, TradeStation); it works on other Python bots with reduced coverage.

## How accurate is it?

We tuned version 1.3.0 on 30 public GitHub bots and tested it on 23 new public bots it had never seen. On those, 13 of its 16 FAIL flags were real problems (81%; the previous version: 18 of 43), critical FAIL flags were right 5 of 6 times, and it flagged 21 of 26 real gaps (as FAIL or WARN) and missed 5. The samples are small. Method, history and limits: https://0dtebot.com/trading-bot-checker-accuracy

## Limits

It is a pattern scan: it can miss things and raise false alarms. Weaker matches are reported as WARN, not FAIL. A clean result is not a guarantee.

Since 1.3.0, checks whose FAIL flags were right less than 90% of the time report WARN ("worth checking") instead of FAIL, and a folder with no real order code gets no FAIL. It has no check at all for some bug classes, for example a stop-loss sent as a limit order, bracket legs left working after a close, or duplicate close orders. Write fake-broker tests for a half day, a rejected exit and an empty positions read.

## Badge

Ran the checker on your bot? You can add this badge to your README:

```markdown
[![Checked by Trading Bot Checker](https://0dtebot.com/badge/checked.svg)](https://0dtebot.com/trading-bot-checker)
```

It only says that you, the owner, ran Trading Bot Checker on the code. It is not a certification or an audit, and it does not mean the bot is safe: the checker can miss problems. For dark backgrounds use `https://0dtebot.com/badge/checked-dark.svg`.

Background: [we checked 10 AI-written options bots; all 10 had critical gaps](https://0dtebot.com/we-checked-10-ai-written-options-bots).

Educational software, not investment advice. Made by [0DTE Bot](https://0dtebot.com).
