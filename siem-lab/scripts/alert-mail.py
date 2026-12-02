#!/usr/bin/env python3
"""
Alarm e-postasi -- alarm indeksinden okur, SMTP ile ozet mail gonderir.

NEDEN BU SCRIPT VAR (LISANS)
Kibana'nin Email konnektoru GOLD lisans ister; bu kumede olculdu ve kapali:
    Index        basic   acik
    Server log   basic   acik
    Email        gold    KAPALI
    Webhook      gold    KAPALI
Gold'un satigi sey mail gondermek degil, KIBANA'NIN SENIN YERINE gondermesi.
Alarm verisi zaten Basic'te alarm indeksinde duruyor. Biz oradan okuyup
smtplib ile gonderiyoruz -- ek bagimlilik yok, lisans maliyeti yok.
Sonuc ayni; degisen sey isi kimin yaptigi.

TICKET FORWARDER'DAN NEDEN AYRI
alert-forwarder.py ayni indeksi okuyup Black Ticket'a ticket aciyor. Mail'i
oraya eklemek kolay olurdu ama YANLIS olurdu:
  - Tek checkpoint olurdu; ticket acilmis alarmlar icin mail geri alinamazdi.
  - Tek hata alani olurdu; SMTP dusunce ticket acilmasi da dururdu.
Bildirim yolu ile kayit yolu uretimde de ayri tutulur. Ayri script, ayri
checkpoint, ayri hata alani.

ALARM YORGUNLUGU -- IKI KARAR
1. SIDDET ESIGI. Ticket HER alarma acilir; mail sadece ALERT_MAIL_MIN_SEVERITY
   ve ustu icin gider. Her seye mail atmak, kimsenin maile bakmamasiyla biter.
2. OZET (DIGEST). Bir calistirmada 40 alarm varsa 40 mail DEGIL, bir mail
   gider; kural bazinda gruplanir. 40 ayri mail, insanlari filtre yazmaya
   iter -- ve filtre bir gun gercek olani da yutar.

MAILHOG -- MAIL DISARI CIKMAZ
Lab SMTP'si MailHog: gelen her seyi yakalar, bellekte tutar, arayuzde gosterir.
Gercek alici, gercek parola, gercek posta kutusu yok.
    arayuz : http://localhost:8025
Uretime gecerken degisen tek sey .env'deki SMTP_HOST/SMTP_PORT (ve gerekiyorsa
SMTP_USER/SMTP_PASSWORD). Kod aynen kalir.

Kullanim:
    python scripts/alert-mail.py --test        # tek deneme maili gonder
    python scripts/alert-mail.py --dry-run     # ne gonderilecekti, gostersin
    python scripts/alert-mail.py               # yeni alarmlari ozetle gonder
    python scripts/alert-mail.py --since 24h   # checkpoint'i yok say
    python scripts/alert-mail.py --status
"""
from __future__ import annotations

import argparse
import base64
import json
import smtplib
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
STATE = LAB / "var" / "state" / ".alert-mail-state.json"
ALERTS_INDEX = ".internal.alerts-security.alerts-default-*"
KIBANA = "http://localhost:5601"

# Siddet siralamasi. Esik karsilastirmasi bu sozluge gore yapilir.
SIDDET = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Bir ozette en fazla kac alarm listelenir. Ustu "+N tane daha" olur --
# mail'i okunmaz hale getirmemek icin.
LISTE_SINIRI = 25


def env(key: str, varsayilan: str | None = None) -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    if varsayilan is not None:
        return varsayilan
    raise SystemExit(f".env icinde {key} yok")


def es_search(body: dict) -> dict:
    auth = "Basic " + base64.b64encode(
        f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()
    req = urllib.request.Request(
        f"http://localhost:9200/{ALERTS_INDEX}/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth})
    return json.load(urllib.request.urlopen(req))


def durum_oku() -> dict:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def durum_yaz(s: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(s, indent=1), encoding="utf-8")


def yeni_alarmlar(since: str, esik: str) -> list[dict]:
    """Checkpoint'ten sonraki, esigi gecen alarmlari zaman sirasiyla getirir."""
    izin = [ad for ad, p in SIDDET.items() if p >= SIDDET.get(esik, 3)]
    res = es_search({
        "size": 200,
        "sort": [{"@timestamp": "asc"}],
        "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gt": since}}},
            {"terms": {"kibana.alert.severity": izin}},
            # Yapi tasi (building block) alarmlari analiste gosterilmez;
            # baska kurallarin girdisidir, tek baslarina bildirim degildir.
            {"bool": {"must_not": {"exists": {
                "field": "kibana.alert.building_block_type"}}}},
        ]}},
    })
    return res.get("hits", {}).get("hits", [])


def alarm_ozeti(hit: dict) -> dict:
    s = hit["_source"]
    esik_sonuc = s.get("kibana.alert.threshold_result") or {}
    terimler = esik_sonuc.get("terms") or []
    kaynak = next((str(t.get("value")) for t in terimler
                   if t.get("field") in ("source.ip", "host.name", "user.name")),
                  s.get("source.ip") or s.get("host.name") or "-")
    return {
        "kural": s.get("kibana.alert.rule.name", "-"),
        "siddet": s.get("kibana.alert.severity", "-"),
        "risk": s.get("kibana.alert.risk_score", 0),
        "zaman": (s.get("@timestamp") or "")[:19].replace("T", " "),
        "kaynak": kaynak,
        "sayi": esik_sonuc.get("count"),
        "uuid": s.get("kibana.alert.uuid", ""),
        "ts": s.get("@timestamp", ""),
    }


def kibana_link(a: dict) -> str:
    if not a["uuid"]:
        return f"{KIBANA}/app/security/alerts"
    return (f"{KIBANA}/app/security/alerts/redirect/{a['uuid']}"
            f"?index=.alerts-security.alerts-default&timestamp={a['ts']}")


def ozet_kur(alarmlar: list[dict]) -> tuple[str, str, str]:
    """(konu, duz metin, html) ureten tek yer."""
    en_yuksek = max(alarmlar, key=lambda a: SIDDET.get(a["siddet"], 0))["siddet"]
    kurallar: dict[str, list[dict]] = {}
    for a in alarmlar:
        kurallar.setdefault(a["kural"], []).append(a)

    n = len(alarmlar)
    if len(kurallar) == 1:
        konu = f"[SIEM/{en_yuksek.upper()}] {n} alarm -- {next(iter(kurallar))}"
    else:
        konu = (f"[SIEM/{en_yuksek.upper()}] {n} alarm, "
                f"{len(kurallar)} kural")

    satirlar = [f"{n} yeni alarm, {len(kurallar)} kuraldan.", ""]
    html = [
        "<div style=\"font-family:system-ui,sans-serif;font-size:14px\">",
        f"<p><b>{n}</b> yeni alarm, <b>{len(kurallar)}</b> kuraldan.</p>",
    ]
    gosterilen = 0
    for kural, grup in sorted(kurallar.items(),
                              key=lambda kv: -SIDDET.get(kv[1][0]["siddet"], 0)):
        sid = grup[0]["siddet"]
        satirlar.append(f"{kural}  [{sid}]  {len(grup)} alarm")
        html.append(f"<h3 style=\"margin:16px 0 4px\">{kural} "
                    f"<span style=\"color:#888;font-weight:400\">"
                    f"[{sid}] {len(grup)} alarm</span></h3>")
        html.append("<table cellpadding=6 cellspacing=0 border=0 "
                    "style=\"border-collapse:collapse;font-size:13px\">")
        for a in grup:
            if gosterilen >= LISTE_SINIRI:
                break
            gosterilen += 1
            adet = f" x{a['sayi']}" if a["sayi"] else ""
            satirlar.append(f"    {a['zaman']}  kaynak={a['kaynak']}{adet}  "
                            f"risk={a['risk']}")
            satirlar.append(f"        {kibana_link(a)}")
            html.append(
                f"<tr style=\"border-top:1px solid #eee\">"
                f"<td>{a['zaman']}</td><td><code>{a['kaynak']}</code>{adet}</td>"
                f"<td>risk {a['risk']}</td>"
                f"<td><a href=\"{kibana_link(a)}\">alarmi ac</a></td></tr>")
        html.append("</table>")
        satirlar.append("")

    if n > gosterilen:
        satirlar.append(f"... +{n - gosterilen} alarm daha (mail kisaltildi)")
        html.append(f"<p><i>+{n - gosterilen} alarm daha "
                    f"(mail kisaltildi)</i></p>")

    satirlar += ["", "Bu mail SIEM labindan otomatik gonderildi.",
                 "Ticket'lar Black Ticket'ta ayrica aciliyor."]
    html += ["<hr style=\"border:0;border-top:1px solid #eee;margin:20px 0\">",
             "<p style=\"color:#888;font-size:12px\">Bu mail SIEM labindan "
             "otomatik gonderildi. Ticket'lar Black Ticket'ta ayrica "
             "aciliyor.</p></div>"]
    return konu, "\n".join(satirlar), "\n".join(html)


def gonder(konu: str, metin: str, html: str) -> None:
    m = EmailMessage()
    m["Subject"] = konu
    m["From"] = env("ALERT_MAIL_FROM", "siem@blackticket.local")
    m["To"] = env("ALERT_MAIL_TO", "soc@blackticket.local")
    m["Date"] = formatdate(localtime=True)
    m["Message-ID"] = make_msgid(domain="blackticket.local")
    m.set_content(metin)
    m.add_alternative(html, subtype="html")

    host = env("SMTP_HOST", "localhost")
    port = int(env("SMTP_PORT", "1025"))
    kullanici = env("SMTP_USER", "")
    parola = env("SMTP_PASSWORD", "")
    with smtplib.SMTP(host, port, timeout=15) as s:
        # MailHog'da ikisi de yok. Uretimde .env'ye eklenince kendiliginden
        # devreye girer -- kodu degistirmek gerekmez.
        if kullanici:
            s.starttls()
            s.login(kullanici, parola)
        s.send_message(m)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--test", action="store_true",
                    help="ornek bir deneme maili gonder")
    ap.add_argument("--since", default="", help="ornek: 24h, 7d")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--min-severity", default="",
                    help="varsayilan .env'deki ALERT_MAIL_MIN_SEVERITY")
    a = ap.parse_args()

    s = durum_oku()
    if a.status:
        print(f"\n  son alarm    : {s.get('last_ts', '-')}")
        print(f"  gonderilen   : {s.get('sent_total', 0)} alarm "
              f"/ {s.get('mail_total', 0)} mail")
        print(f"  son calisma  : {s.get('last_run', '-')}")
        print(f"  esik         : {env('ALERT_MAIL_MIN_SEVERITY', 'high')}")
        print(f"  alici        : {env('ALERT_MAIL_TO', '-')}")
        print(f"  SMTP         : {env('SMTP_HOST','localhost')}:"
              f"{env('SMTP_PORT','1025')}\n")
        return

    if a.test:
        konu, metin, html = ozet_kur([{
            "kural": "SMTP yolu denemesi", "siddet": "high", "risk": 73,
            "zaman": datetime.now(timezone.utc).isoformat(timespec="seconds")[:19]
            .replace("T", " "),
            "kaynak": "127.0.0.1", "sayi": 1, "uuid": "", "ts": ""}])
        gonder(konu.replace("[SIEM/", "[SIEM-TEST/", 1), metin, html)
        print(f"  deneme maili gonderildi -> {env('ALERT_MAIL_TO')}")
        print(f"  oku: http://localhost:{env('MAILHOG_UI_PORT', '8025')}")
        return

    esik = a.min_severity or env("ALERT_MAIL_MIN_SEVERITY", "high")
    if esik not in SIDDET:
        raise SystemExit(f"Gecersiz siddet: {esik}. Gecerli: {', '.join(SIDDET)}")

    # --since 24h  -> "now-24h" (checkpoint yok sayilir)
    # aksi halde   -> checkpoint (ISO damga), o da yoksa son 15 dakika
    since = f"now-{a.since}" if a.since else (s.get("last_ts") or "now-15m")

    hits = yeni_alarmlar(since, esik)
    alarmlar = [alarm_ozeti(h) for h in hits]
    print(f"[mail] esik={esik}  since={since}  yeni alarm={len(alarmlar)}")
    if not alarmlar:
        return

    konu, metin, html = ozet_kur(alarmlar)
    if a.dry_run:
        print(f"\n  KONU: {konu}\n")
        print("\n".join("  " + r for r in metin.splitlines()[:20]))
        print(f"\n  ... (DRY RUN -- gonderilmedi)")
        return

    gonder(konu, metin, html)
    s["last_ts"] = alarmlar[-1]["ts"] or s.get("last_ts")
    s["sent_total"] = s.get("sent_total", 0) + len(alarmlar)
    s["mail_total"] = s.get("mail_total", 0) + 1
    s["last_run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    durum_yaz(s)
    print(f"[mail] {len(alarmlar)} alarm tek ozet mailde gonderildi")
    print(f"       oku: http://localhost:{env('MAILHOG_UI_PORT', '8025')}")


if __name__ == "__main__":
    main()
