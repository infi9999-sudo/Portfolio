#!/usr/bin/env python3
"""
毎日自動更新スクリプト（GitHub Actions 用）
- Secrets の PORTFOLIO_BASE_JSON から保有銘柄を読む（リポジトリに生データを置かない）
- Yahoo Finance Chart API で日本株・米国株・ドル円・連動指数を取得
- 既存の data.enc.json があれば復号して日次/月次の履歴を追記
- AES-GCM + PBKDF2 で暗号化して data.enc.json に保存（index.html の Web Crypto API と互換）
"""

import base64
import datetime as dt
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).resolve().parent.parent
ENC_PATH = ROOT / "data.enc.json"
ITERATIONS = 120000
JST = dt.timezone(dt.timedelta(hours=9))


# 初期シード履歴（過去3年分・指数/為替ベースの参考試算）
SEED_HISTORY = [
    {"label": "2024/01", "value": 11479259, "cost": 13339232},
    {"label": "2024/02", "value": 12028249, "cost": 13339232},
    {"label": "2024/03", "value": 12324127, "cost": 13339232},
    {"label": "2024/04", "value": 12273006, "cost": 13339232},
    {"label": "2024/05", "value": 12589193, "cost": 13339232},
    {"label": "2024/06", "value": 12889314, "cost": 13339232},
    {"label": "2024/07", "value": 12924566, "cost": 13339232},
    {"label": "2024/08", "value": 12363615, "cost": 13339232},
    {"label": "2024/09", "value": 12338592, "cost": 13339232},
    {"label": "2024/10", "value": 12722167, "cost": 13339232},
    {"label": "2024/11", "value": 12897314, "cost": 13339232},
    {"label": "2024/12", "value": 13059754, "cost": 13339232},
    {"label": "2025/01", "value": 13180954, "cost": 13339232},
    {"label": "2025/02", "value": 12909752, "cost": 13339232},
    {"label": "2025/03", "value": 12544938, "cost": 13339232},
    {"label": "2025/04", "value": 12166826, "cost": 13339232},
    {"label": "2025/05", "value": 12739364, "cost": 13339232},
    {"label": "2025/06", "value": 13060522, "cost": 13339232},
    {"label": "2025/07", "value": 13476602, "cost": 13339232},
    {"label": "2025/08", "value": 13826970, "cost": 13339232},
    {"label": "2025/09", "value": 14196571, "cost": 13339232},
    {"label": "2025/10", "value": 14803259, "cost": 13339232},
    {"label": "2025/11", "value": 15016250, "cost": 13339232},
    {"label": "2025/12", "value": 15201308, "cost": 13339232},
    {"label": "2026/01", "value": 15710512, "cost": 13339232},
    {"label": "2026/02", "value": 16281267, "cost": 13339232},
    {"label": "2026/03", "value": 15305030, "cost": 13339232},
    {"label": "2026/04", "value": 16463666, "cost": 13339232},
    {"label": "2026/05", "value": 17194892, "cost": 13339232},
    {"label": "2026/06", "value": 17344682, "cost": 13339232},
    {"label": "2026/07", "value": 17255150, "cost": 13339232},
    {"label": "2026/08", "value": 17556264, "cost": 13339232},
    {"label": "2026/09", "value": 17245604, "cost": 13339232},
    {"label": "2026/10", "value": 16905133, "cost": 13339232},
    {"label": "2026/11", "value": 16598208, "cost": 13339232},
]


def fetch_quote(symbol: str) -> tuple[float | None, float | None]:
    """(最新価格, 前営業日終値) を返す"""
    encoded = urllib.parse.quote(symbol, safe="")
    url = f"https://query1.finance.yahoo.com/v8/finance/chart/{encoded}?range=10d&interval=1d"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; PortfolioUpdater/1.0)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        result = data["chart"]["result"][0]
        meta = result.get("meta", {})
        closes = result["indicators"]["quote"][0].get("close", [])
        valid = [float(c) for c in closes if c is not None]

        latest = float(meta["regularMarketPrice"]) if meta.get("regularMarketPrice") is not None else (valid[-1] if valid else None)
        prev = None
        if meta.get("previousClose") is not None:
            prev = float(meta["previousClose"])
        elif len(valid) >= 2:
            # 場中で valid[-1] が当日価格のときは valid[-2] を前日終値とする
            prev = valid[-2]
        elif valid:
            prev = valid[-1]
        return latest, prev
    except Exception as exc:
        print(f"[warn] failed to fetch {symbol}: {exc}", file=sys.stderr)
    return None, None


def fetch_latest_price(symbol: str) -> float | None:
    latest, _ = fetch_quote(symbol)
    return latest


def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_json(payload: dict, password: str) -> dict:
    salt = os.urandom(16)
    iv = os.urandom(12)
    key = derive_key(password, salt, ITERATIONS)
    aes = AESGCM(key)
    plaintext = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    cipher = aes.encrypt(iv, plaintext, None)
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "cipher": base64.b64encode(cipher).decode("ascii"),
        "iterations": ITERATIONS,
    }


def decrypt_json(enc: dict, password: str) -> dict:
    salt = base64.b64decode(enc["salt"])
    iv = base64.b64decode(enc["iv"])
    cipher = base64.b64decode(enc["cipher"])
    iterations = int(enc.get("iterations", ITERATIONS))
    key = derive_key(password, salt, iterations)
    aes = AESGCM(key)
    plaintext = aes.decrypt(iv, cipher, None)
    return json.loads(plaintext.decode("utf-8"))


def main() -> None:
    password = os.environ.get("PORTFOLIO_PASSWORD", "").strip()
    base_raw = os.environ.get("PORTFOLIO_BASE_JSON", "").strip()

    if not password:
        raise RuntimeError("環境変数 PORTFOLIO_PASSWORD が未設定です。")

    if base_raw:
        base = json.loads(base_raw)
    elif (ROOT / "portfolio_base.json").exists():
        base = json.loads((ROOT / "portfolio_base.json").read_text(encoding="utf-8"))
    else:
        raise RuntimeError("PORTFOLIO_BASE_JSON も portfolio_base.json も見つかりません。")

    # 既存履歴の復元（あれば引き継ぐ）
    history = []
    if ENC_PATH.exists():
        try:
            old_enc = json.loads(ENC_PATH.read_text(encoding="utf-8"))
            old_data = decrypt_json(old_enc, password)
            if isinstance(old_data.get("history"), list):
                history = old_data["history"]
        except Exception as exc:
            print(f"[warn] existing data.enc.json not decrypted: {exc}", file=sys.stderr)

    # 為替・日経平均・S&P500取得
    base_fx = float(base.get("fxRate", 161.99))
    fetched_fx, prev_fx = fetch_quote("JPY=X")
    latest_fx = fetched_fx or base_fx
    prev_fx = prev_fx or latest_fx
    latest_nikkei = fetch_latest_price("^N225")
    latest_sp500 = fetch_latest_price("^GSPC")
    print(f"USD/JPY: {latest_fx:.2f} (prev: {prev_fx:.2f}) | Nikkei: {latest_nikkei} | S&P500: {latest_sp500}")

    # 連動指数のキャッシュ (latest, prev)
    proxy_cache: dict[str, tuple[float | None, float | None]] = {}

    holdings_out = []
    total_val = 0.0
    total_cost = 0.0

    for item in base["holdings"]:
        h = dict(item)
        sym = h.get("symbol")
        proxy = h.get("proxy")
        prev_price = float(h["price"])
        is_usd = h.get("currency") == "USD"
        prev_fx_used = prev_fx if is_usd else 1.0
        cur_fx_used = latest_fx if is_usd else 1.0

        if sym:
            p_now, p_prev = fetch_quote(sym)
            if p_now is not None:
                h["price"] = round(p_now, 2)
            if p_prev is not None:
                prev_price = round(p_prev, 2)
        elif proxy:
            psym = proxy["symbol"]
            if psym not in proxy_cache:
                proxy_cache[psym] = fetch_quote(psym)
            p_now, p_prev = proxy_cache[psym]
            p_base = float(proxy.get("baseClose", 0))
            if p_now is not None and p_base > 0:
                ratio = p_now / p_base
                if proxy.get("currency") == "USD":
                    ratio *= latest_fx / base_fx
                h["price"] = round(float(item["price"]) * ratio)
                if p_prev is not None:
                    prev_ratio = p_prev / p_base
                    if proxy.get("currency") == "USD":
                        prev_ratio *= prev_fx / base_fx
                    prev_price = round(float(item["price"]) * prev_ratio)
                else:
                    prev_price = h["price"]
        else:
            # 現金など
            prev_price = float(h["price"])

        mult = cur_fx_used
        val = float(h["qty"]) * float(h["price"]) * mult
        prev_val = float(h["qty"]) * prev_price * prev_fx_used
        day_diff = round(val - prev_val)
        day_pct = round(((val - prev_val) / prev_val) * 100, 2) if prev_val > 0 else 0.0
        h["dayDiff"] = day_diff
        h["dayPct"] = day_pct

        cost = (
            float(h["qty"]) * float(h["cost"])
            if h.get("costCurrency") == "JPY"
            else float(h["qty"]) * float(h["cost"]) * mult
        )
        total_val += val
        total_cost += cost

        # 内部用メタは公開データから外しても問題ないが、残す場合はそのまま
        h.pop("symbol", None)
        h.pop("proxy", None)
        holdings_out.append(h)

    now = dt.datetime.now(JST)
    label_day = now.strftime("%Y/%m/%d")
    total_val_i = round(total_val)
    total_cost_i = round(total_cost)

    # 履歴が少ない場合（初回実行など）は過去3年分の参考推移を先頭に補完する
    if len(history) <= 1:
        history = [dict(p) for p in SEED_HISTORY] + history

    entry = {"label": label_day, "value": total_val_i, "cost": total_cost_i}
    if latest_nikkei is not None:
        entry["nikkei"] = round(latest_nikkei, 2)
    if latest_sp500 is not None:
        entry["sp500Jpy"] = round(latest_sp500 * latest_fx)

    # 同日の点があれば上書き、なければ追加
    if history and history[-1].get("label") == label_day:
        history[-1] = entry
    else:
        history.append(entry)

    payload = {
        "updatedAt": now.strftime("%Y-%m-%d %H:%M JST（自動更新）"),
        "fxRate": round(latest_fx, 2),
        "isSample": False,
        "holdings": holdings_out,
        "history": history[-180:],  # 直近180点まで保持
    }

    enc = encrypt_json(payload, password)
    ENC_PATH.write_text(json.dumps(enc, indent=2), encoding="utf-8")
    print(f"Updated data.enc.json | Total: JPY {total_val_i:,} | Cost: JPY {total_cost_i:,}")


if __name__ == "__main__":
    main()
