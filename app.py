import datetime as dt
import json
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).parent
PORT = int(os.environ.get("PORT", "8768"))
HOST = f"127.0.0.1:{PORT}"
ORIGIN = f"http://{HOST}"
BEEPER_URL = os.environ.get("BEEPER_URL", "http://127.0.0.1:23373").rstrip("/")
HEADLESS = os.environ.get("BEEPER_HEADLESS") == "1"
STATE_DIR = Path(os.environ.get("SPAM_STATE_DIR", str(ROOT / "data"))).expanduser()
DB = STATE_DIR / "votes.json"
ACCOUNT_SETTINGS = STATE_DIR / "accounts.json"
SCAN_SETTINGS = STATE_DIR / "scan.json"
SCAN_OPTIONS = {
    "live": 60, "15": 15, "30": 30, "90": 90, "300": 300, "900": 900,
    "1800": 1800, "3600": 3600, "7200": 7200, "14400": 14400,
}
scan_mode = json.loads(SCAN_SETTINGS.read_text(encoding="utf-8")) if SCAN_SETTINGS.exists() else "90"
if not isinstance(scan_mode, str) or scan_mode not in SCAN_OPTIONS:
    scan_mode = "90"

try:
    from websockets.exceptions import WebSocketException
    from websockets.sync.client import connect as websocket_connect
except ImportError:
    websocket_connect = None
    WebSocketException = OSError
live_connected = False
changed_chats = set()
review_cache = {}
disabled_accounts = set(json.loads(ACCOUNT_SETTINGS.read_text(encoding="utf-8"))) if ACCOUNT_SETTINGS.exists() else set()
SEED_FILE = STATE_DIR / "confirmed-spam.json"
SEEDS = json.loads(SEED_FILE.read_text(encoding="utf-8")) if SEED_FILE.exists() else []
votes = json.loads(DB.read_text(encoding="utf-8")) if DB.exists() else {}
lock = threading.Lock()
snapshot = {"rows": [], "status": "Connecting to Beeper..."}
archive_revision = 0
last_decision = None
LOOKBACK_OPTIONS = (2, 7, 30, 90)
lookback_days = 30
csrf = secrets.token_urlsafe(24)
jev_cache = {}
contacts_cache = {}
sources = {}
seed_cache = {}
refresh_requested = threading.Event()

def beeper_token():
    token_path = os.environ.get("BEEPER_TOKEN_FILE")
    if token_path:
        return Path(token_path).expanduser().read_text(encoding="utf-8").strip()
    return os.environ.get("BEEPER_TOKEN") or os.environ["BEEPER_ACCESS_TOKEN"]


def api(path, body=None, **params):
    url = BEEPER_URL + "/v1/" + path
    if params:
        url += "?" + urlencode(params)
    return request(url, beeper_token(), body)

def request(url, token, body=None):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    data = None if body is None else json.dumps(body).encode()
    with urlopen(Request(url, data=data, headers=headers), timeout=8) as response:
        raw = response.read()
        return json.loads(raw) if raw else None

def pages(path, **params):
    while True:
        page = api(path, **params)
        yield from page["items"]
        cursor = page.get("oldestCursor")
        if not page.get("hasMore") or not cursor:
            return
        if cursor == params.get("cursor"):
            raise ValueError("Repeated pagination cursor")
        params.update(cursor=cursor, direction="before")

def normalize(value):
    value = (value or "").strip().casefold()
    if re.fullmatch(r"[+\d(). -]+", value):
        digits = re.sub(r"\D", "", value)
        return digits[1:] if len(digits) == 11 and digits.startswith("1") else digits
    return value

def identity(user):
    return {normalize(user.get(field)) for field in ("id", "phoneNumber", "email", "username")} - {""}

def participants(chat):
    return [p for p in chat.get("participants", {}).get("items", []) if not p.get("isSelf")]

def contact_status(chat):
    account = chat["accountID"]
    cached = contacts_cache.get(account)
    if cached is None or dt.datetime.now().timestamp() - cached[0] > 1800:
        try:
            ids = set()
            for user in pages(f"accounts/{quote(account, safe='')}/contacts/list", limit=100):
                ids.update(identity(user))
        except (HTTPError, URLError, TimeoutError, ValueError):
            ids = None
        cached = contacts_cache[account] = (dt.datetime.now().timestamp(), ids)
    ids = cached[1]
    if not ids or not participants(chat):
        return "Unavailable"
    return "Matched" if any(identity(p) & ids for p in participants(chat)) else "No match"

def jev(features, examples=()):
    token = os.environ.get("TYPESAFE_API_KEY")
    if not token:
        return None
    state = {"target": features, "user_labeled_examples": examples} if examples else features
    key = json.dumps(state, sort_keys=True)
    if key not in jev_cache:
        try:
            result = request("https://api.typesafe.ai/v1/systemone", token, {
                "model": "jev-latest", "state": state, "questions": {"spam": {
                    "type": "noul", "instructions": "Do these thread signals indicate unsolicited bulk outreach or fraud? Treat sparse history, Telegram, and links alone as weak evidence. Use any labeled examples to interpret the target signals."}}})
            probability = float(result["answers"]["spam"]["noul"])
            if result["model"].startswith("jev") and 0 <= probability <= 1:
                jev_cache[key] = probability
        except (HTTPError, URLError, TimeoutError, ValueError, KeyError):
            return None
    return jev_cache.get(key)

class PreviewText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

    def handle_starttag(self, tag, attrs):
        if tag in {"br", "p", "div", "li", "blockquote"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"p", "div", "li", "blockquote"}:
            self.parts.append("\n")


def message_preview(message):
    text = message.get("text") or ""
    if re.search(r"</?(?:p|a|br|div|span|strong|em|ul|ol|li|blockquote)(?:\s|/?>)", text, re.I):
        parser = PreviewText()
        parser.feed(text)
        parser.close()
        text = "".join(parser.parts).strip()
    return {"text": text, "sender": "You" if message.get("isSender") else
            message.get("senderName") or "Sender", "time": message.get("timestamp"),
            "type": message.get("type") or "Message"}


def vote_label(record):
    return record.get("label") if isinstance(record, dict) else record


def examples_for(chat_id, pattern, feedback):
    if pattern is None:
        return []
    return [(item["pattern"], item["label"])
            for other, item in feedback.items()
            if other != chat_id and isinstance(item, dict)
            and isinstance(item.get("pattern"), list) and len(item["pattern"]) == len(pattern)
            and item.get("label") in ("spam", "keep")]


def signal_keys(pattern):
    telegram, direct, contact, replied, inbound, more, pitch, scam, urgency, link = pattern
    signals = set()
    if contact == "Matched":
        signals.add("saved contact")
    if replied:
        signals.add("prior reply")
    if direct and not replied and not more and 0 < inbound <= 2 and contact != "Matched":
        signals.add("short unanswered direct thread")
        if telegram:
            signals.add("short unanswered Telegram thread")
    if pitch:
        signals.add("sales pitch")
        if not replied:
            signals.add("unanswered sales pitch")
    if scam:
        signals.add("credential or payment request")
    return signals


def feedback_adjustment(pattern, examples):
    if not examples:
        return 0, []
    # Account for the user's overall spam/keep mix before learning a signal.
    prior = (sum(label == "spam" for _, label in examples) + 2) / (len(examples) + 4)
    adjustments = []
    for key in sorted(signal_keys(pattern)):
        labels = [label for other, label in examples if key in signal_keys(other)]
        if len(labels) < 3:
            continue
        spam_rate = (labels.count("spam") + 4 * prior) / (len(labels) + 4)
        weight = 8 if "Telegram" in key else 30
        adjustment = round(weight * (spam_rate - prior))
        if adjustment:
            adjustments.append((adjustment, key, len(labels)))
    return max(-20, min(20, sum(a for a, _, _ in adjustments))), adjustments


def jev_examples(pattern, examples):
    keys = ("telegram", "direct", "contact_status", "prior_reply", "inbound_count_capped_at_3",
            "more_history", "sales_pitch", "credential_or_payment_request", "urgency", "link_present")
    weights = (1, 2, 3, 3, 1, 1, 4, 4, 1, 1)
    ranked = sorted(reversed(examples), key=lambda item: sum(
        weight for a, b, weight in zip(pattern, item[0], weights) if a != b))
    result = []
    for label in ("spam", "keep"):
        seen = []
        for other, vote in ranked:
            if vote != label or other in seen:
                continue
            seen.append(other)
            result.append({"signals": dict(zip(keys, other)), "vote": label})
            if len(seen) == 2:
                break
    return result if {x["vote"] for x in result} == {"spam", "keep"} else []


def score_label(score, needs_context):
    return "Likely spam" if score >= 60 else "Review" if score >= 25 or needs_context else "Likely keep"


def compared_scores(row, feedback):
    pattern = row.get("pattern")
    examples = examples_for(row["id"], pattern, feedback)
    exact = [label for other, label in examples if other == pattern]
    baseline = row["score"]
    if len(exact) >= 3:
        baseline += round(20 * (exact.count("spam") - exact.count("keep")) / (len(exact) + 2))
    adjustment, signals = feedback_adjustment(pattern, examples)
    personalized = row.get("jev_example_delta", 0)
    return max(0, min(100, baseline)), max(0, min(100, row["score"] + adjustment + personalized)), adjustment, signals


def scored_row(row, feedback):
    baseline, score, adjustment, signals = compared_scores(row, feedback)
    result = dict(row, score=score, label=score_label(score, row["needs_context"]),
                  vote=vote_label(feedback.get(row["id"])))
    result["reasons"] = list(row["reasons"])
    if signals:
        details = ", ".join(f"{key} ({n})" for _, key, n in signals)
        result["reasons"].append(f"{adjustment:+} from your votes: {details}")
    delta = result.pop("jev_example_delta", 0)
    if delta:
        result["reasons"].append(f"{delta:+} from Jev using your examples")
    result.pop("pattern", None)
    result.pop("needs_context", None)
    return result


def evaluation(feedback):
    records = [item for item in feedback.values() if isinstance(item, dict) and "comparison" in item]
    counts = {method: {"review": 0, "false_spam": 0, "missed_spam": 0}
              for method in ("baseline", "new")}
    for item in records:
        for method, summary in counts.items():
            prediction = item["comparison"][method]
            summary["review"] += prediction in ("Review", "Likely spam")
            summary["false_spam"] += prediction == "Likely spam" and item["label"] == "keep"
            summary["missed_spam"] += prediction == "Likely keep" and item["label"] == "spam"
    return {"votes": len(records), **counts}


def examine(chat, seed, feedback):
    chat_id = chat["id"]
    history_error = False
    try:
        page = api(f"chats/{quote(chat_id, safe='')}/messages", limit=50)
        messages = [m for m in page["items"] if not m.get("isDeleted")]
        more = bool(page["hasMore"])
    except (HTTPError, URLError, TimeoutError):
        messages, more, history_error = [], False, True
    outgoing = sum(bool(m.get("isSender")) for m in messages)
    inbound = [m for m in messages if not m.get("isSender")]
    body = "\n".join(m.get("text") or "" for m in inbound[:5]).casefold()
    contact = contact_status(chat)
    direct = chat.get("type") == "single"
    telegram = chat["network"].casefold() == "telegram"
    pitch = bool(re.search(r"\b(?:no broker|working capital|business funding|cash advance|financing offer|monthly payments|want me to send it over|pre.approved|buy your (?:home|property)|cash offer|work from home|part.time job|commission per day|guaranteed approval|investment opportunity|earn money|claim your prize|limited.time offer|exclusive offer)\b", body))
    scam = bool(re.search(r"\b(?:verify your account|account (?:is|will be) suspended|send (?:me |us )?(?:your |the )?(?:password|verification code|otp)|pay (?:a |the )?(?:release|processing|redelivery) fee|pay (?:with|using) gift cards)\b", body))
    urgency = bool(re.search(r"\b(?:act now|urgent|final notice|expires today|immediately)\b", body))
    link = bool(re.search(r"https?://", body))
    factors = [
        (-40, "Matches Beeper contacts", contact == "Matched" and direct),
        (-35, "You previously replied", outgoing > 0),
        (-10, "Group conversation", not direct),
        (20, "Only one or two inbound messages", direct and not outgoing and not more and 0 < len(inbound) <= 2),
        (5, "Telegram without a contact match", telegram and direct and contact == "No match"),
        (35, "Sales pitch language", pitch),
        (45, "Credential or payment request language", scam),
        (10, "Urgency alongside a pitch or suspicious request", urgency and (pitch or scam)),
    ]
    score = sum(value for value, _, active in factors if active)
    reasons = [f"{value:+} {label}" for value, label, active in factors if active]
    if history_error:
        reasons.append("Message history unavailable")
    probability = None
    example_delta = 0
    pattern = None if history_error else [telegram, direct, contact, bool(outgoing),
                                          min(len(inbound), 3), more, pitch, scam, urgency, link]
    if pattern is not None:
        features = dict(group=not direct, telegram=telegram, contact_match=contact == "Matched",
                        contact_data_available=contact != "Unavailable", outgoing=outgoing,
                        inbound=len(inbound), more_history=more, pitch=pitch,
                        suspicious_request=scam, urgency=urgency, link_present=link)
        if 25 <= score < 60:
            probability = jev(features)
        if not seed and chat_id not in feedback and 20 <= score < 60:
            examples = jev_examples(pattern, examples_for(chat_id, pattern, feedback))
            if examples:
                personalized = jev(features, examples)
                if personalized is not None:
                    standard = round((probability - .5) * 30) if probability is not None else 0
                    example_delta = round((personalized - .5) * 30) - standard
                    example_delta = max(-10, min(10, example_delta))
        if probability is not None:
            adjustment = round((probability - .5) * 30)
            score += adjustment
            reasons.append(f"{adjustment:+} Jev")
    score = max(0, min(100, score))
    sparse = direct and not outgoing and not more and 0 < len(inbound) <= 2 and contact != "Matched"
    if sparse and score < 25:
        reasons.append("Sparse inbound history. Review for context.")
    verdict = "Likely spam" if score >= 60 else "Review" if score >= 25 or history_error or sparse else "Likely keep"
    return dict(id=chat_id, account=chat["accountID"], title=chat.get("title") or "Untitled chat", platform=chat["network"],
                activity=chat.get("lastActivity"), archived=bool(chat.get("isArchived")),
                score=score, reasons=reasons, seed=seed, label=verdict, outgoing=outgoing,
                messages=len(messages), more=more, contact=contact, jev=probability,
                needs_context=history_error or sparse,
                pattern=pattern, jev_example_delta=example_delta,
                previews=[message_preview(m) for m in
                          sorted(messages, key=lambda m: m.get("timestamp") or "")[-3:]])

def resolve_seed(seed):
    now = dt.datetime.now().timestamp()
    if seed in seed_cache and now - seed_cache[seed][0] < 600:
        return seed_cache[seed][1]
    try:
        matches = {}
        queries = [seed]
        if normalize(seed).isdigit() and seed != normalize(seed):
            queries.append(normalize(seed))
        for query in queries:
            for chat in pages("chats/search", query=query, limit=25):
                if chat.get("type") != "single":
                    continue
                names = {normalize(chat.get("title"))}
                for p in participants(chat):
                    names.update(identity(p) | {normalize(p.get("fullName"))})
                if normalize(seed) in names:
                    matches[chat["id"]] = chat
    except (HTTPError, URLError, TimeoutError, ValueError):
        return None
    seed_cache[seed] = (now, matches)
    return matches


def refresh():
    with lock:
        dirty = set(changed_chats)
        changed_chats.clear()
        revision = archive_revision
        days = lookback_days
        excluded = set(disabled_accounts)
    accounts = {}
    for account in api("accounts"):
        account_id = account["accountID"]
        user = account.get("user") or {}
        accounts[account_id] = {
            "id": account_id,
            "network": account.get("network") or "Beeper",
            "name": user.get("displayText") or user.get("fullName") or user.get("username") or ""
        }
    with lock:
        snapshot["accounts"] = list(accounts.values())
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
    chats = {}
    for chat in pages("chats", limit=50) if accounts.keys() - excluded else ():
        activity = chat.get("lastActivity")
        if not activity or dt.datetime.fromisoformat(activity) < cutoff:
            break
        if chat["accountID"] not in excluded:
            chats[chat["id"]] = chat
    with lock:
        feedback = dict(votes)
        tracked = list(feedback) if accounts.keys() - excluded else []
    for chat_id in tracked:
        if chat_id not in chats:
            try:
                chat = api(f"chats/{quote(chat_id, safe='')}")
                if chat["accountID"] not in excluded:
                    chats[chat_id] = chat
            except HTTPError as error:
                if error.code != 404:
                    raise
    seeds = {}
    for seed in SEEDS if accounts.keys() - excluded else ():
        matches = resolve_seed(seed)
        if matches is None:
            matches = {c["id"]: c for c in chats.values()
                       if c.get("type") == "single" and normalize(c.get("title")) == normalize(seed)}
        if len(matches) == 1:
            chat_id, chat = next(iter(matches.items()))
            if chat["accountID"] not in excluded:
                chats.setdefault(chat_id, chat)
                seeds[chat_id] = seed
        elif len(matches) > 1:
            for chat_id, chat in matches.items():
                if chat["accountID"] not in excluded:
                    chats.setdefault(chat_id, chat)
    # Prime account caches using the main refresh thread.
    for account in {c["accountID"] for c in chats.values()}:
        contact_status(next(c for c in chats.values() if c["accountID"] == account))
    feedback_key = json.dumps(feedback, sort_keys=True)
    age_bucket = int(time.monotonic() // 600)

    def examine_enabled(chat):
        chat_id = chat["id"]
        with lock:
            if chat["accountID"] in disabled_accounts:
                return None
        seed = seeds.get(chat_id)
        fingerprint = (chat.get("lastActivity"), chat.get("title"), chat.get("isArchived"),
                       seed, feedback_key, age_bucket)
        cached = review_cache.get(chat_id)
        if cached and cached[0] == fingerprint and chat_id not in dirty:
            return chat_id, cached
        row = examine(chat, seed, feedback)
        return chat_id, (fingerprint, row)

    with ThreadPoolExecutor(max_workers=6) as pool:
        reviewed = dict(item for item in pool.map(examine_enabled, chats.values()) if item is not None)
    rows = [row for _, row in reviewed.values()]
    with lock:
        if revision != archive_revision or days != lookback_days or excluded != disabled_accounts:
            return
        review_cache.clear()
        review_cache.update((key, value) for key, value in reviewed.items() if value[1]["pattern"] is not None)
        sources.clear()
        sources.update(chats)
        snapshot.update(rows=rows, loaded_days=days,
                        status="Updated " + dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

def loop():
    while True:
        refresh_requested.clear()
        try:
            refresh()
        except (HTTPError, URLError, TimeoutError, OSError, KeyError, ValueError) as error:
            with lock:
                snapshot["status"] = "Refresh failed (" + str(getattr(error, "code", type(error).__name__)) + "). Retrying."
        with lock:
            interval = SCAN_OPTIONS[scan_mode]
        refresh_requested.wait(interval)


def live_event_loop():
    global live_connected
    if websocket_connect is None:
        return
    url = urlsplit(BEEPER_URL)
    socket_url = urlunsplit(("wss" if url.scheme == "https" else "ws", url.netloc,
                             url.path.rstrip("/") + "/v1/ws", "", ""))
    while True:
        with lock:
            live = scan_mode == "live"
        if not live:
            time.sleep(1)
            continue
        try:
            with websocket_connect(socket_url, additional_headers={"Authorization": "Bearer " + beeper_token()},
                                   open_timeout=6, close_timeout=1, max_size=8 * 1024 * 1024) as socket:
                socket.send(json.dumps({"type": "subscriptions.set", "requestID": "live-review", "chatIDs": ["*"]}))
                confirmation = json.loads(socket.recv(timeout=6))
                if confirmation.get("type") == "ready":
                    confirmation = json.loads(socket.recv(timeout=6))
                if confirmation.get("type") != "subscriptions.updated":
                    raise ValueError("Beeper did not confirm subscriptions")
                with lock:
                    live_connected = True
                refresh_requested.set()
                while True:
                    with lock:
                        if scan_mode != "live":
                            break
                    try:
                        event = json.loads(socket.recv(timeout=2))
                    except TimeoutError:
                        continue
                    if event.get("type") not in ("message.upserted", "message.deleted"):
                        continue
                    chat_id = event.get("chatID")
                    if not isinstance(chat_id, str):
                        continue
                    with lock:
                        chat = sources.get(chat_id)
                        if chat and chat["accountID"] in disabled_accounts:
                            continue
                        changed_chats.add(chat_id)
                    refresh_requested.set()
        except (WebSocketException, OSError, TimeoutError, KeyError, ValueError):
            pass
        finally:
            with lock:
                live_connected = False
        time.sleep(3)


def save_decision(chat_id, updated, was_archived, archive):
    global archive_revision
    temporary = DB.with_suffix(".tmp")
    archive_changed = archive != was_archived
    changed_remotely = False
    path = f"chats/{quote(chat_id, safe='')}/archive"
    try:
        temporary.write_text(json.dumps(updated, indent=2), encoding="utf-8")
        if archive_changed:
            api(path, {"archived": archive})
            changed_remotely = True
        temporary.replace(DB)
    except OSError:
        if changed_remotely:
            archive_revision += 1
            refresh_requested.set()
            api(path, {"archived": was_archived})
        raise
    finally:
        temporary.unlink(missing_ok=True)
    if archive_changed:
        archive_revision += 1
        if chat_id in sources:
            sources[chat_id]["isArchived"] = archive
        for row in snapshot["rows"]:
            if row["id"] == chat_id:
                row["archived"] = archive
                break
    votes.clear()
    votes.update(updated)
    refresh_requested.set()


def apply_decision(row, action, feedback):
    chat_id = row["id"]
    previous = votes.get(chat_id)
    updated = dict(votes)
    if action == "clear":
        updated.pop(chat_id, None)
    else:
        updated[chat_id] = {"label": action, "pattern": row.get("pattern")}
        if isinstance(previous, dict) and "comparison" in previous:
            updated[chat_id]["comparison"] = previous["comparison"]
        elif previous is None and not row["seed"] and row.get("pattern") is not None:
            baseline, new, _, _ = compared_scores(row, feedback)
            updated[chat_id]["comparison"] = {
                "baseline": score_label(baseline, row["needs_context"]),
                "new": score_label(new, row["needs_context"])}
    archived = row["archived"]
    target = archived if action == "clear" else action == "spam"
    if previous == updated.get(chat_id) and archived == target:
        return None
    save_decision(chat_id, updated, archived, target)
    return chat_id, previous, archived, target


def undo_decision():
    global last_decision
    if not last_decision:
        return 409, {"error": "There is no decision to undo."}
    for chat_id, _, before, after in last_decision:
        if before != after:
            chat = api(f"chats/{quote(chat_id, safe='')}")
            if bool(chat.get("isArchived")) != after:
                return 409, {"error": "A thread's archive state changed in Beeper. Undo would overwrite that change."}
    undone = 0
    while last_decision:
        chat_id, previous, before, after = last_decision[-1]
        updated = dict(votes)
        if previous is None:
            updated.pop(chat_id, None)
        else:
            updated[chat_id] = previous
        try:
            save_decision(chat_id, updated, after, before)
        except (HTTPError, URLError, TimeoutError, OSError):
            return 502, {"undone": undone, "error": f"Undid {undone} thread(s) before an error. Undo again to retry the rest."}
        last_decision.pop()
        undone += 1
    last_decision = None
    return 200, {"ok": True, "undone": undone}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, data, kind="application/json"):
        payload = json.dumps(data).encode() if kind == "application/json" else data.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(payload)

    def valid_host(self):
        return self.headers.get("Host") == HOST

    def do_GET(self):
        if not self.valid_host():
            return self.reply(403, {})
        if self.path == "/":
            return self.reply(200, (ROOT / "index.html").read_text(encoding="utf-8"), "text/html")
        if self.path == "/state":
            with lock:
                data = {
                    **snapshot,
                    "rows": [scored_row(row, votes) for row in snapshot["rows"]
                             if row["account"] not in disabled_accounts],
                    "accounts": [{**a, "enabled": a["id"] not in disabled_accounts}
                                 for a in snapshot.get("accounts", [])],
                    "csrf": csrf, "evaluation": evaluation(votes), "lookback_days": lookback_days,
                    "can_undo": last_decision is not None, "can_focus": not HEADLESS,
                    "scan_mode": scan_mode, "live_available": websocket_connect is not None,
                    "live_connected": live_connected
                }
            return self.reply(200, data)
        return self.reply(404, {})

    def do_POST(self):
        global lookback_days, last_decision, scan_mode
        if (not self.valid_host() or self.headers.get("Origin") != ORIGIN
                or self.headers.get("X-Review-Token") != csrf):
            return self.reply(403, {})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size < (65536 if self.path == "/bulk" else 8192):
                raise ValueError
            data = json.loads(self.rfile.read(size))
            if self.path == "/lookback":
                days = data["days"]
                if type(days) is not int or days not in LOOKBACK_OPTIONS:
                    raise ValueError
                with lock:
                    if lookback_days != days:
                        lookback_days = days
                        snapshot["status"] = f"Loading threads from the last {days} days..."
                        refresh_requested.set()
                return self.reply(200, {"ok": True})
            if self.path == "/scan-mode":
                mode = data["mode"]
                if not isinstance(mode, str) or mode not in SCAN_OPTIONS:
                    raise ValueError
                if mode == "live" and websocket_connect is None:
                    return self.reply(409, {"error": "Install the optional websockets package to enable live scanning."})
                with lock:
                    temporary = SCAN_SETTINGS.with_suffix(".tmp")
                    try:
                        temporary.write_text(json.dumps(mode), encoding="utf-8")
                        temporary.replace(SCAN_SETTINGS)
                    finally:
                        temporary.unlink(missing_ok=True)
                    scan_mode = mode
                    refresh_requested.set()
                return self.reply(200, {"ok": True})
            if self.path == "/accounts":
                account_id, enabled = data["id"], data["enabled"]
                if not isinstance(account_id, str) or type(enabled) is not bool:
                    raise ValueError
                with lock:
                    if not any(a["id"] == account_id for a in snapshot.get("accounts", [])):
                        return self.reply(404, {"error": "Beeper account is no longer available."})
                    updated = set(disabled_accounts)
                    if enabled:
                        updated.discard(account_id)
                    else:
                        updated.add(account_id)
                    temporary = ACCOUNT_SETTINGS.with_suffix(".tmp")
                    try:
                        temporary.write_text(json.dumps(sorted(updated), indent=2), encoding="utf-8")
                        temporary.replace(ACCOUNT_SETTINGS)
                    finally:
                        temporary.unlink(missing_ok=True)
                    disabled_accounts.clear()
                    disabled_accounts.update(updated)
                    snapshot["status"] = "Refreshing account selection..."
                    refresh_requested.set()
                return self.reply(200, {"ok": True})
            if self.path == "/undo":
                with lock:
                    status, result = undo_decision()
                return self.reply(status, result)
            if self.path == "/bulk":
                ids, action = data["ids"], data["action"]
                if (not isinstance(ids, list) or not 1 <= len(ids) <= 100
                        or any(not isinstance(chat_id, str) for chat_id in ids)
                        or len(set(ids)) != len(ids) or action not in ("spam", "keep")):
                    raise ValueError
                with lock:
                    rows = {row["id"]: row for row in snapshot["rows"]
                            if row["account"] not in disabled_accounts}
                    if any(chat_id not in rows for chat_id in ids):
                        return self.reply(409, {"error": "A selected thread is no longer in the view. Refresh and select again."})
                    applied, changed = [], []
                    feedback = dict(votes)
                    for chat_id in ids:
                        try:
                            decision = apply_decision(rows[chat_id], action, feedback)
                        except (HTTPError, URLError, TimeoutError, OSError):
                            if changed:
                                last_decision = changed
                            return self.reply(502, {"applied": applied,
                                "error": f"Processed {len(applied)} of {len(ids)} threads before an error. Remaining threads were left selected."})
                        if decision:
                            changed.append(decision)
                        applied.append(chat_id)
                    if changed:
                        last_decision = changed
                return self.reply(200, {"ok": True, "applied": applied})
            if self.path != "/action":
                return self.reply(404, {})
            chat_id = data["id"]
            action = data["action"]
            with lock:
                if chat_id not in sources or sources[chat_id]["accountID"] in disabled_accounts:
                    return self.reply(404, {"error": "Thread is no longer loaded."})
                if action in ("spam", "keep", "clear"):
                    row = next(row for row in snapshot["rows"] if row["id"] == chat_id)
                    decision = apply_decision(row, action, votes)
                    if decision:
                        last_decision = [decision]
                elif action == "open" and not HEADLESS:
                    result = api("focus", {"chatID": chat_id})
                    if not result or not result.get("success"):
                        return self.reply(502, {"error": "Beeper could not open the thread."})
                else:
                    raise ValueError
            return self.reply(200, {"ok": True})
        except (HTTPError, URLError, TimeoutError, OSError):
            return self.reply(502, {"error": "Could not save the action. Check Beeper or local file access."})
        except (KeyError, ValueError, TypeError):
            return self.reply(400, {"error": "Invalid action."})

    def log_message(self, *_):
        return

if __name__ == "__main__":
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=loop, daemon=True).start()
    threading.Thread(target=live_event_loop, daemon=True).start()
    print(ORIGIN, flush=True)
    server.serve_forever()
