#!/usr/bin/env python3
"""什么值得买 好价监控：只推 DDR5 内存条 / PCIe 固态硬盘，推送到微信（WxPusher）。

数据源：search.smzdm.com 搜索接口，按发布时间排序（order=time），
免浏览器（用 RSSHub 同款算法生成风控 cookie w_tsfp）。
"""

import base64
import hashlib
import html
import json
import os
import re
import time
import urllib.parse
import urllib.request

SEARCH_API = "https://search.smzdm.com/search_v4/search_data"
WXPUSHER_API = "https://wxpusher.zjiecode.com/api/send/message/simple-push"
WAF_KEY = b"tg09It3*9h"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")

# 搜索关键词（可在工作流里用 KEYWORDS 环境变量覆盖，逗号分隔）
KEYWORDS = [k.strip() for k in os.environ.get("KEYWORDS", "DDR5,固态硬盘").split(",") if k.strip()]
# 每个关键词翻几页（每页 20 条，按时间倒序）
PAGES = int(os.environ.get("PAGES", "2"))
# 单条消息最多放多少个商品（每次运行最多发一条，不会超过微信 10 条/天）
MAX_ITEMS = int(os.environ.get("MAX_ITEMS", "40"))
STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json")

# 标题里出现这些词就排除（整机、移动硬盘、NAS、配件等）
EXCLUDE_WORDS = [
    "移动固态", "移动硬盘", "硬盘盒", "硬盘柜", "扩展坞", "读卡器", "u盘", "内存卡",
    "nas", "整机", "主机", "游戏本", "轻薄本", "笔记本电脑", "平板", "手机",
    "相机", "路由器", "显示器", "显卡", "主板", "机箱", "电源", "散热", "键盘", "鼠标", "耳机",
    "电池", "贴膜", "保护套", "二手",
]
# 明确不是 PCIe 的固态
SATA_WORDS = ["sata", "2.5英寸", "2.5寸", "2.5 英寸"]


def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for ch in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(ch ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


def waf_cookie(url: str) -> str:
    now = int(time.time() * 1000)
    fingerprint = os.urandom(16).hex()
    salt = os.urandom(16).hex()
    origin = "{0.scheme}://{0.netloc}/".format(urllib.parse.urlparse(url))
    payload = json.dumps({
        "timestamp": now,
        "basets": now,
        "loadts": now,
        "fingerprint": fingerprint,
        "abnormal": "0" * 32,
        "referer": urllib.parse.quote(origin, safe=""),
        "uri": urllib.parse.quote(url, safe=""),
        "checksum": hashlib.md5((url + fingerprint + salt + str(now)).encode()).hexdigest(),
    }, separators=(",", ":"))
    token = base64.b64encode(rc4(WAF_KEY, payload.encode())).decode()
    return "x-waf-captcha-referer=; w_tsfp=" + token


def fetch(keyword: str, page: int) -> list:
    query = {
        "f": "web",
        "keyword": keyword,
        "limit": "20",
        "page": str(page),
        "order": "time",
        "search_tab": "haojia",
        "search_scene": "",
        "search_scenarios": "",
        "type": "",
    }
    url = SEARCH_API + "?" + urllib.parse.urlencode(query)
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Cookie": waf_cookie(url),
        "Referer": "https://search.smzdm.com/",
        "Accept": "application/json, text/plain, */*",
    })
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8", "ignore"))
    if str(data.get("error_code")) != "0":
        print("接口返回异常:", data.get("error_msg"))
        return []
    rows = (data.get("data") or {}).get("rows") or []
    print(f"[{keyword}] 第{page}页 {len(rows)} 条")
    return rows


def is_target(title: str) -> bool:
    t = title.lower()
    if any(w in t for w in EXCLUDE_WORDS):
        return False
    # DDR5：排除 GDDR5 / LPDDR5 这类；标题同时出现 DDR4 且更多时按 DDR4 处理
    if re.search(r"(?<![a-z])ddr5", t):
        return t.count("ddr4") < t.count("ddr5")
    # 固态：只要 NVMe/PCIe/普通固态，排除明确 SATA
    if any(w in t for w in ("固态", "ssd", "nvme")):
        return not any(w in t for w in SATA_WORDS)
    return False


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"ids": []}


def save_state(state: dict) -> None:
    state["ids"] = state["ids"][-1000:]
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=0)


def build_html(items: list) -> str:
    rows = []
    for it in items:
        title = html.escape(it["title"])
        rows.append(
            "<tr>"
            f'<td><a href="{html.escape(it["url"])}">{title}</a></td>'
            f'<td>{html.escape(it["price"])}</td>'
            f'<td>{html.escape(it["mall"])}</td>'
            f'<td>{html.escape(it["date"])}</td>'
            "</tr>"
        )
    return (
        "<h3>DDR5 内存 / PCIe 固态 好价</h3>"
        '<table border="1" cellspacing="0" cellpadding="4" style="border-collapse:collapse">'
        "<tr><th>商品</th><th>价格</th><th>平台</th><th>时间</th></tr>"
        + "".join(rows)
        + "</table>"
    )


def push_wx(items: list) -> bool:
    spt = os.environ.get("SPT", "").strip()
    if not spt:
        print("未配置 SPT，跳过推送")
        return False
    body = {
        "spt": spt,
        "summary": "DDR5/SSD 好价",
        "contentType": 2,
        "content": build_html(items),
    }
    req = urllib.request.Request(
        WXPUSHER_API,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.loads(resp.read().decode("utf-8", "ignore"))
    print("WxPusher response:", result)
    return str(result.get("code")) == "1000"


def main() -> None:
    state = load_state()
    seen = set(state["ids"])
    first_run = not seen

    candidates = {}
    for kw in KEYWORDS:
        for page in range(1, PAGES + 1):
            try:
                rows = fetch(kw, page)
            except Exception as exc:
                print(f"[{kw}] 第{page}页请求失败: {type(exc).__name__} {exc}")
                rows = []
            for row in rows:
                article_id = str(row.get("article_id") or "")
                title = (row.get("article_title") or "").strip()
                if not article_id or not title or article_id in seen:
                    continue
                if row.get("article_channel_type") not in ("youhui", "faxian"):
                    continue
                if not is_target(title):
                    continue
                mall = ""
                if isinstance(row.get("article_mall"), list) and row["article_mall"]:
                    mall = row["article_mall"][0].get("article_title", "")
                candidates[article_id] = {
                    "id": article_id,
                    "title": title,
                    "url": row.get("article_url") or "",
                    "price": str(row.get("article_price") or ""),
                    "mall": mall,
                    "date": row.get("article_format_date") or "",
                }
            time.sleep(1)

    items = sorted(candidates.values(), key=lambda x: x["date"], reverse=True)
    # 首次运行（没有历史记录）只推今天的，避免把很久以前的旧好价一次性推出来
    if first_run:
        items = [it for it in items if ":" in it["date"]]

    print(f"命中 {len(items)} 条")
    for it in items:
        print(" -", it["date"], it["price"], it["title"][:60])

    if not items:
        print("没有新好价，跳过推送")
        return

    to_push = items[:MAX_ITEMS]
    if len(items) > MAX_ITEMS:
        print(f"超过单条上限，只推最新 {MAX_ITEMS} 条，其余直接标记为已读")
    if not push_wx(to_push):
        # 推送失败就不记录已读，下一轮会重试（同时让 Actions 显示失败，方便发现配置问题）
        raise SystemExit(1)
    # 推送成功后把本轮抓到的都记为已读，避免下一轮重复推旧好价
    for it in items:
        seen.add(it["id"])
    state["ids"] = list(seen)
    save_state(state)
    print(f"已推送 {len(to_push)} 条")


if __name__ == "__main__":
    main()
