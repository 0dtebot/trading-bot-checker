"""A deliberately broken example bot, for trying trading-bot-checker.

Do not run it. It shows the bugs the checker looks for:
- a hard-coded close time (wrong on a 1:00 PM ET half day)
- an exit marked CLOSED as soon as the sell is sent, before any fill
- a failed positions read treated as "no positions"
- a broad except that swallows order errors
"""
from datetime import date, datetime, time

from alpaca.trading.client import TradingClient

EXIT_AT = time(15, 45)


def same_day_call(strike: float) -> str:
    """OCC symbol of a SPY call that expires today (0DTE)."""
    return f"SPY{date.today():%y%m%d}C{int(strike * 1000):08d}"


class Bot:
    def __init__(self, broker: TradingClient):
        self.broker = broker
        self.positions = {}

    def should_exit(self, now: datetime) -> bool:
        return now.time() >= EXIT_AT

    def close(self, symbol: str) -> None:
        pos = self.positions[symbol]
        try:
            self.broker.submit_order(symbol=symbol, qty=pos["qty"], side="sell", type="market")
        except Exception:
            pass
        pos["state"] = "CLOSED"

    def sync_positions(self) -> None:
        try:
            held = {p.symbol for p in self.broker.get_all_positions()}
        except Exception:
            held = set()
        for symbol, pos in self.positions.items():
            if symbol not in held:
                pos["state"] = "CLOSED"


def main() -> None:
    import time as _time
    bot = Bot(TradingClient("KEY_FROM_ENV", "SECRET_FROM_ENV", paper=True))
    while True:
        bot.sync_positions()
        if bot.should_exit(datetime.now()):
            for symbol in list(bot.positions):
                bot.close(symbol)
        _time.sleep(30)


if __name__ == "__main__":
    main()
