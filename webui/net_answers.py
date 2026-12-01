"""The answers that keep a sample going: what the fake internet says to the services a sample checks first.

A sample in isolated mode is answered by ``net_servers``; what it is told decides whether it carries on. Almost
everything gets ``NO_TASK``, the empty 200. A few services are asked before anything else, and a sample parses their
answer: what its public address is, which country it is in (a stealer that sees no country, or the wrong one, stops),
whether its Telegram bot or Discord webhook works. ``CREDIBLE`` maps those hosts to answers in the format the real
service uses, down to the bytes: a JSON field the sample expects and does not find is a crash, and an address with a
newline the real service does not send is one a strict parser (Python's ``ipaddress``, Go's ``net.ParseIP``) refuses.
Where the real service ends its answer with a newline, so does ours, and where it does not, ours does not either.

What the answers of one session agree on lives here, in one place, for every server of the session: the public
address, its country, city and network (``_PROFILES``, one drawn per session) and the counters of the bot APIs. A
sample that asks two services and gets two countries has found a sandbox. The session is the ``SessionContext`` the
servers are given; nothing is written to it, the facts are held beside it for as long as it lives.

Every answer here is written for this project.
"""

import collections
import json
import re
import secrets
import threading
import time
import weakref
from email.utils import formatdate
from urllib.parse import parse_qsl

# Where the guest seems to be. One is drawn per session; all lookups of that session answer with it. The addresses
# are in each provider's residential ranges and the names are what its reverse DNS looks like.
_PROFILES = (
    {"ip": "87.123.198.41", "hostname": "p577bc629.dip0.t-ipconnect.de", "city": "Berlin", "region": "Berlin",
     "region_code": "BE", "country": "DE", "eu": True, "country_name": "Germany", "continent": "Europe",
     "continent_code": "EU", "postal": "10115", "lat": 52.52, "lon": 13.405, "timezone": "Europe/Berlin",
     "isp": "Deutsche Telekom AG", "asn": 3320, "calling_code": "49", "currency": "EUR"},
    {"ip": "73.162.51.94", "hostname": "c-73-162-51-94.hsd1.ca.comcast.net", "city": "San Jose",
     "region": "California", "region_code": "CA", "country": "US", "eu": False, "country_name": "United States",
     "continent": "North America", "continent_code": "NA", "postal": "95112", "lat": 37.3394, "lon": -121.895,
     "timezone": "America/Los_Angeles", "isp": "Comcast Cable Communications, LLC", "asn": 7922,
     "calling_code": "1", "currency": "USD"},
    {"ip": "86.143.27.210", "hostname": "host86-143-27-210.range86-143.btcentralplus.com", "city": "Manchester",
     "region": "England", "region_code": "ENG", "country": "GB", "eu": False, "country_name": "United Kingdom",
     "continent": "Europe", "continent_code": "EU", "postal": "M1", "lat": 53.4808, "lon": -2.2426,
     "timezone": "Europe/London", "isp": "British Telecommunications PLC", "asn": 2856, "calling_code": "44",
     "currency": "GBP"},
)


class _Facts:
    """What one session's answers agree on: where the guest seems to be, and the counters of the bot APIs."""

    def __init__(self, profile):
        self.profile = profile
        self._ids = 1000 + secrets.randbelow(9000)
        self._lock = threading.Lock()

    def next_id(self):
        with self._lock:
            self._ids += 1
            return self._ids


_FACTS = weakref.WeakKeyDictionary()
_FACTS_LOCK = threading.Lock()


def _facts(ctx):
    """The facts of the session ``ctx`` belongs to: every server given the same context answers alike."""
    with _FACTS_LOCK:
        facts = _FACTS.get(ctx)
        if facts is None:
            facts = _FACTS[ctx] = _Facts(_PROFILES[secrets.randbelow(len(_PROFILES))])
        return facts


_REASONS = {200: "OK", 204: "No Content", 404: "Not Found"}


def _response(status, body=b"", content_type="application/json"):
    if isinstance(body, str):
        body = body.encode("utf-8")
    lines = ["HTTP/1.1 %d %s" % (status, _REASONS[status]), "Date: " + formatdate(usegmt=True)]
    if status != 204:
        lines += ["Content-Type: " + content_type, "Content-Length: %d" % len(body)]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body if status != 204 else b"")


def _json(value, status=200):
    return _response(status, json.dumps(value, separators=(",", ":")))


def _text(value):
    return _response(200, value, "text/plain; charset=utf-8")


def _segments(request):
    return [part for part in request.path.split("/") if part]


def _query(request):
    return dict(parse_qsl(request.query, keep_blank_values=True))


def _as_name(p):
    return "AS%d %s" % (p["asn"], p["isp"])


def _plain_ip(end):
    """The answer of a service that gives the address as text, ended as that service ends it (``end``)."""

    def answer(request, facts):
        ip = facts.profile["ip"]
        if _query(request).get("format") == "json" or _segments(request)[-1:] == ["json"]:
            return _json({"ip": ip})
        return _text(ip + end)

    return answer


def _ifconfig_co(request, facts):
    p = facts.profile
    info = collections.OrderedDict((
        ("ip", p["ip"]), ("ip_decimal", int.from_bytes(bytes(int(x) for x in p["ip"].split(".")), "big")),
        ("country", p["country_name"]), ("country_iso", p["country"]), ("country_eu", p["eu"]),
        ("region_name", p["region"]), ("region_code", p["region_code"]), ("zip_code", p["postal"]),
        ("city", p["city"]), ("latitude", p["lat"]), ("longitude", p["lon"]), ("time_zone", p["timezone"]),
        ("asn", "AS%d" % p["asn"]), ("asn_org", p["isp"]), ("hostname", p["hostname"])))
    field = (_segments(request) or ["ip"])[0]
    if field == "json":
        return _json(info)
    plain = {"ip": "ip", "country": "country", "country-iso": "country_iso", "city": "city", "asn": "asn"}
    if field in plain:
        return _text("%s\n" % info[plain[field]])
    return _text(p["ip"] + "\n")


def _ipinfo(p):
    return {"ip": p["ip"], "hostname": p["hostname"], "city": p["city"], "region": p["region"],
            "country": p["country"], "loc": "%s,%s" % (p["lat"], p["lon"]), "org": _as_name(p),
            "postal": p["postal"], "timezone": p["timezone"], "readme": "https://ipinfo.io/missingauth"}


def _ipinfo_io(request, facts):
    info = _ipinfo(facts.profile)
    parts = [s for s in _segments(request) if not re.match(r"\d+\.\d+\.\d+\.\d+\Z", s)]
    field = parts[0] if parts else "json"
    if field == "json":
        return _json(info)
    if field in info:
        return _text(info[field] if field == "ip" else info[field] + "\n")
    return _json(info)


def _ip_api(p):
    return collections.OrderedDict((
        ("status", "success"), ("country", p["country_name"]), ("countryCode", p["country"]),
        ("region", p["region_code"]), ("regionName", p["region"]), ("city", p["city"]), ("zip", p["postal"]),
        ("lat", p["lat"]), ("lon", p["lon"]), ("timezone", p["timezone"]), ("isp", p["isp"]), ("org", p["isp"]),
        ("as", _as_name(p)), ("query", p["ip"])))


def _ip_api_com(request, facts):
    info = _ip_api(facts.profile)
    wanted = [f for f in _query(request).get("fields", "").split(",") if f in info]
    if wanted:
        info = collections.OrderedDict((k, info[k]) for k in wanted)
    form = (_segments(request) or ["json"])[0]
    if form == "line":
        return _text("".join("%s\n" % v for v in info.values()))
    if form == "csv":
        return _text(",".join(str(v) for v in info.values()) + "\n")
    return _json(info)


def _ipapi_co(request, facts):
    p = facts.profile
    info = {"ip": p["ip"], "network": p["ip"].rsplit(".", 1)[0] + ".0/24", "version": "IPv4", "city": p["city"],
            "region": p["region"], "region_code": p["region_code"], "country": p["country"],
            "country_name": p["country_name"], "country_code": p["country"], "continent_code": p["continent_code"],
            "postal": p["postal"], "latitude": p["lat"], "longitude": p["lon"], "timezone": p["timezone"],
            "country_calling_code": "+" + p["calling_code"], "currency": p["currency"], "asn": "AS%d" % p["asn"],
            "org": p["isp"]}
    parts = [s for s in _segments(request) if not re.match(r"\d+\.\d+\.\d+\.\d+\Z", s)]
    field = parts[0] if parts else "json"
    if field in info:
        return _text(str(info[field]))
    return _json(info)


def _ipwho(request, facts):
    p = facts.profile
    return _json({"ip": p["ip"], "success": True, "type": "IPv4", "continent": p["continent"],
                  "continent_code": p["continent_code"], "country": p["country_name"], "country_code": p["country"],
                  "region": p["region"], "region_code": p["region_code"], "city": p["city"],
                  "latitude": p["lat"], "longitude": p["lon"], "postal": p["postal"],
                  "calling_code": p["calling_code"],
                  "connection": {"asn": p["asn"], "org": p["isp"], "isp": p["isp"]},
                  "timezone": {"id": p["timezone"]}})


def _freegeoip(request, facts):
    p = facts.profile
    fields = collections.OrderedDict((
        ("IP", p["ip"]), ("CountryCode", p["country"]), ("CountryName", p["country_name"]),
        ("RegionCode", p["region_code"]), ("RegionName", p["region"]), ("City", p["city"]),
        ("ZipCode", p["postal"]), ("TimeZone", p["timezone"]), ("Latitude", p["lat"]), ("Longitude", p["lon"]),
        ("MetroCode", 0)))
    if (_segments(request) or ["json"])[0] == "xml":
        body = "".join("\t<%s>%s</%s>\n" % (k, v, k) for k, v in fields.items())
        return _response(200, '<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n%s</Response>\n' % body,
                         "application/xml")
    names = ("ip", "country_code", "country_name", "region_code", "region_name", "city", "zip_code", "time_zone",
             "latitude", "longitude", "metro_code")
    return _json(collections.OrderedDict(zip(names, fields.values())))


def _geoplugin(request, facts):
    p = facts.profile
    return _json({"geoplugin_request": p["ip"], "geoplugin_status": 200, "geoplugin_city": p["city"],
                  "geoplugin_region": p["region"], "geoplugin_regionCode": p["region_code"],
                  "geoplugin_countryCode": p["country"], "geoplugin_countryName": p["country_name"],
                  "geoplugin_continentCode": p["continent_code"], "geoplugin_latitude": str(p["lat"]),
                  "geoplugin_longitude": str(p["lon"]), "geoplugin_timezone": p["timezone"],
                  "geoplugin_currencyCode": p["currency"]})


def _myip_com(request, facts):
    p = facts.profile
    return _json({"ip": p["ip"], "country": p["country_name"], "cc": p["country"]})


def _httpbin(request, facts):
    if request.path.rstrip("/") == "/ip":
        return _json({"origin": facts.profile["ip"]})
    return None


def _dyndns(request, facts):
    return _response(200, "<html><head><title>Current IP Check</title></head><body>Current IP Address: %s</body>"
                          "</html>\r\n" % facts.profile["ip"], "text/html")


def _params(request):
    """The parameters of a bot API call, from the query and from a form, JSON or multipart body."""
    params = _query(request)
    ctype = request.headers.get("content-type", "").lower()
    body = request.body
    try:
        if "json" in ctype:
            value = json.loads(body.decode("utf-8"))
            if isinstance(value, dict):
                params.update({k: v for k, v in value.items() if isinstance(v, (str, int))})
        elif "multipart" in ctype:
            for name, value in re.findall(rb'name="([^"]+)"\r\n\r\n(.{0,4096}?)\r\n--', body, re.S):
                params[name.decode("latin-1")] = value.decode("utf-8", "replace")
            names = re.findall(rb'filename="([^"]*)"', body)
            if names:
                params["_filename"] = names[0].decode("utf-8", "replace")
        elif body:
            params.update(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
    except (ValueError, UnicodeDecodeError):
        pass
    return params


_FILE_FIELDS = {"sendDocument": "document", "sendPhoto": "photo", "sendVideo": "video", "sendAudio": "audio",
                "sendVoice": "voice", "sendAnimation": "animation"}


def _telegram(request, facts):
    match = re.match(r"/bot(\d+):[^/]+/(\w+)\Z", request.path)
    if not match:
        return None
    bot_id, method = int(match.group(1)), match.group(2)
    bot = {"id": bot_id, "is_bot": True, "first_name": "Notifier", "username": "notifier%d_bot" % (bot_id % 10000)}
    params = _params(request)
    raw_chat = str(params.get("chat_id", "")).strip()
    if re.match(r"-?\d+\Z", raw_chat):
        chat_id = int(raw_chat)
        chat = {"id": chat_id, "type": "private" if chat_id > 0 else "supergroup"}
        chat.update({"first_name": "User"} if chat_id > 0 else {"title": "Group"})
    else:
        chat = {"id": -1001000000000 - facts.next_id(), "type": "channel", "title": raw_chat.lstrip("@") or "Channel",
                "username": raw_chat.lstrip("@") or "channel"}
    file_id = lambda: "BQACAgIAAxkBAAI" + secrets.token_urlsafe(24)    # noqa: E731
    if method == "getMe":
        result = dict(bot, can_join_groups=True, can_read_all_group_messages=False, supports_inline_queries=False)
    elif method == "getUpdates":
        result = []
    elif method == "getChat":
        result = chat
    elif method == "getFile":
        result = {"file_id": params.get("file_id", file_id()), "file_unique_id": secrets.token_urlsafe(12)[:16],
                  "file_size": 0, "file_path": "documents/file_%d" % facts.next_id()}
    elif method == "getWebhookInfo":
        result = {"url": "", "has_custom_certificate": False, "pending_update_count": 0}
    elif method.startswith("send") or method in ("forwardMessage", "copyMessage", "editMessageText"):
        result = {"message_id": facts.next_id(), "from": bot, "chat": chat, "date": int(time.time())}
        if "text" in params:
            result["text"] = params["text"]
        if "caption" in params:
            result["caption"] = params["caption"]
        field = _FILE_FIELDS.get(method)
        if field:
            item = {"file_id": file_id(), "file_unique_id": secrets.token_urlsafe(12)[:16],
                    "file_size": len(request.body)}
            if field == "photo":
                result[field] = [dict(item, width=1280, height=720)]
            else:
                result[field] = dict(item, file_name=params.get("_filename") or "file",
                                     mime_type="application/octet-stream")
        if method == "sendMediaGroup":
            result = [result]
    else:
        result = True
    return _json({"ok": True, "result": result})


def _discord(request, facts):
    match = re.match(r"/api(?:/v\d+)?/webhooks/(\d+)/([^/]+)/?\Z", request.path)
    if not match:
        return None
    hook_id, token = match.groups()
    if request.method == "POST":
        if _query(request).get("wait", "").lower() != "true":
            return _response(204)
        params = _params(request)
        snowflake = str((int(time.time() * 1000) - 1420070400000) << 22 | facts.next_id() % 4096)
        return _json({"id": snowflake, "type": 0, "content": str(params.get("content", "")),
                      "channel_id": str(int(hook_id) + 1), "webhook_id": hook_id, "attachments": [], "embeds": [],
                      "author": {"bot": True, "id": hook_id, "username": params.get("username", "Notifications"),
                                 "avatar": None, "discriminator": "0000"},
                      "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00", time.gmtime())})
    if request.method in ("PATCH", "DELETE"):
        return _response(204)
    return _json({"type": 1, "id": hook_id, "name": "Notifications", "avatar": None,
                  "channel_id": str(int(hook_id) + 1), "guild_id": str(int(hook_id) + 2), "application_id": None,
                  "token": token})


# Host pattern -> the answer for a request to it (a full response, or None for NO_TASK). A pattern matches the
# name itself and every name below it ("ipify.org" is api.ipify.org and api64.ipify.org, not evilipify.org).
CREDIBLE = collections.OrderedDict((
    # measured against the real services: these end in the last digit ...
    ("ipify.org", _plain_ip("")),
    ("ifconfig.me", _plain_ip("")),
    ("ident.me", _plain_ip("")),
    ("ipecho.net", _plain_ip("")),
    ("whatismyipaddress.com", _plain_ip("")),
    # ... and these with a newline
    ("icanhazip.com", _plain_ip("\n")),
    ("checkip.amazonaws.com", _plain_ip("\n")),
    ("myexternalip.com", _plain_ip("\n")),
    ("wtfismyip.com", _plain_ip("\n")),
    ("api.ip.sb", _plain_ip("\n")),
    ("ifconfig.co", _ifconfig_co),
    ("checkip.dyndns.org", _dyndns),
    ("checkip.dyndns.com", _dyndns),
    ("ipinfo.io", _ipinfo_io),
    ("ip-api.com", _ip_api_com),
    ("ipapi.co", _ipapi_co),
    ("ipwho.is", _ipwho),
    ("ipwhois.app", _ipwho),
    ("freegeoip.app", _freegeoip),
    ("reallyfreegeoip.org", _freegeoip),
    ("geoplugin.net", _geoplugin),
    ("api.myip.com", _myip_com),
    ("httpbin.org", _httpbin),
    ("api.telegram.org", _telegram),
    ("discord.com", _discord),
    ("discordapp.com", _discord),
))


def credible_for(name):
    """The answer of ``CREDIBLE`` for a host name, the most specific pattern first, or None."""
    name = name.strip().rstrip(".").lower()
    best = None
    for pattern, handler in CREDIBLE.items():
        if name == pattern or name.endswith("." + pattern):
            if best is None or len(pattern) > len(best[0]):
                best = (pattern, handler)
    return best[1] if best else None


def answer_for(name, request, ctx):
    """The answer of ``CREDIBLE`` to ``request`` for the host ``name`` in the session ``ctx``, or None (``NO_TASK``)."""
    handler = credible_for(name)
    return handler(request, _facts(ctx)) if handler is not None else None
