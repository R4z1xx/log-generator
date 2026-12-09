"""Offline, deterministic IP geolocation: same IP -> same country/city/ASN, like a GeoIP lookup.

Random Internet IPs are spread over a weighted country list by hash. Some IPs are pinned: the office
egress NAT and each user's home connection resolve to the company's country with a consumer ISP ASN,
and scenarios can pin an attacker IP to a chosen country with a hosting-provider ASN.
"""

from __future__ import annotations

import hashlib

# code: (FortiGate/MaxMind-style name, [(city, state, lat, lon)])
COUNTRIES: dict[str, tuple[str, list[tuple[str, str, float, float]]]] = {
    "US": ("United States", [("Ashburn", "Virginia", 39.0438, -77.4874), ("San Jose", "California", 37.3394, -121.895),
                             ("Dallas", "Texas", 32.7831, -96.8067)]),
    "CN": ("China", [("Beijing", "Beijing", 39.9042, 116.4074), ("Shanghai", "Shanghai", 31.2304, 121.4737)]),
    "RU": ("Russian Federation", [("Moscow", "Moscow", 55.7558, 37.6173), ("Saint Petersburg", "St.-Petersburg", 59.9343, 30.3351)]),
    "DE": ("Germany", [("Frankfurt am Main", "Hesse", 50.1109, 8.6821), ("Berlin", "Land Berlin", 52.52, 13.405)]),
    "NL": ("Netherlands", [("Amsterdam", "North Holland", 52.3676, 4.9041)]),
    "FR": ("France", [("Paris", "Paris", 48.8566, 2.3522), ("Lyon", "Auvergne-Rhone-Alpes", 45.764, 4.8357),
                      ("Nantes", "Pays de la Loire", 47.2184, -1.5536), ("Lille", "Hauts-de-France", 50.6292, 3.0573)]),
    "GB": ("United Kingdom", [("London", "England", 51.5072, -0.1276)]),
    "BR": ("Brazil", [("Sao Paulo", "Sao Paulo", -23.5505, -46.6333)]),
    "IN": ("India", [("Mumbai", "Maharashtra", 19.076, 72.8777)]),
    "SG": ("Singapore", [("Singapore", "Singapore", 1.3521, 103.8198)]),
    "JP": ("Japan", [("Tokyo", "Tokyo", 35.6762, 139.6503)]),
    "KR": ("Korea, Republic of", [("Seoul", "Seoul", 37.5665, 126.978)]),
    "VN": ("Viet Nam", [("Hanoi", "Hanoi", 21.0278, 105.8342)]),
    "IR": ("Iran, Islamic Republic of", [("Tehran", "Tehran", 35.6892, 51.389)]),
    "UA": ("Ukraine", [("Kyiv", "Kyiv City", 50.4501, 30.5234)]),
    "RO": ("Romania", [("Bucharest", "Bucuresti", 44.4268, 26.1025)]),
    "TR": ("Turkey", [("Istanbul", "Istanbul", 41.0082, 28.9784)]),
    "CA": ("Canada", [("Toronto", "Ontario", 43.6532, -79.3832)]),
    "HK": ("Hong Kong", [("Hong Kong", "Central and Western", 22.3193, 114.1694)]),
    "ID": ("Indonesia", [("Jakarta", "Jakarta", -6.2088, 106.8456)]),
    "NG": ("Nigeria", [("Lagos", "Lagos", 6.5244, 3.3792)]),
    "PL": ("Poland", [("Warsaw", "Mazovia", 52.2297, 21.0122)]),
    "ES": ("Spain", [("Madrid", "Madrid", 40.4168, -3.7038)]),
    "IT": ("Italy", [("Milan", "Lombardy", 45.4642, 9.19)]),
    "SE": ("Sweden", [("Stockholm", "Stockholm", 59.3293, 18.0686)]),
    "SC": ("Seychelles", [("Victoria", "English River", -4.6191, 55.4513)]),
    "BE": ("Belgium", [("Brussels", "Brussels Capital", 50.8503, 4.3517)]),
    "CH": ("Switzerland", [("Zurich", "Zurich", 47.3769, 8.5417)]),
    "KP": ("Korea, Democratic People's Republic of", [("Pyongyang", "Pyongyang", 39.0392, 125.7625)]),
    "IE": ("Ireland", [("Dublin", "Leinster", 53.3498, -6.2603)]),
}

# Weighted spread of random Internet IPs (scanners, bots, CDNs...)
WEIGHTED = (["US"] * 12 + ["CN"] * 6 + ["RU"] * 5 + ["DE"] * 5 + ["NL"] * 4 + ["FR"] * 4 + ["GB"] * 4 + ["BR"] * 3
            + ["IN"] * 3 + ["SG"] * 2 + ["JP"] * 2 + ["KR"] * 2
            + ["VN", "IR", "UA", "RO", "TR", "CA", "HK", "ID", "NG", "PL", "ES", "IT", "SE", "SC"])

# Consumer / business ISPs per country (ASN, org)
ISP_ASNS: dict[str, list[tuple[int, str]]] = {
    "FR": [(3215, "Orange S.A."), (12322, "Free SAS"), (5410, "Bouygues Telecom SA"), (15557, "Societe Francaise Du Radiotelephone - SFR SA")],
    "BE": [(5432, "Proximus NV"), (6848, "Telenet BV")],
    "CH": [(3303, "Swisscom (Schweiz) AG")],
    "DE": [(3320, "Deutsche Telekom AG"), (3209, "Vodafone GmbH")],
    "GB": [(2856, "British Telecommunications PLC")],
    "US": [(7922, "Comcast Cable Communications, LLC"), (7018, "AT&T Enterprises, LLC")],
    "ES": [(3352, "Telefonica de Espana S.A.U.")],
    "IT": [(3269, "Telecom Italia S.p.A.")],
}
# Hosting / VPS providers: where attacker infrastructure usually sits
HOSTING_ASNS = [(14061, "DigitalOcean, LLC"), (16276, "OVH SAS"), (24940, "Hetzner Online GmbH"),
                (20473, "The Constant Company, LLC"), (9009, "M247 Europe SRL"), (63949, "Akamai Connected Cloud"),
                (212238, "Datacamp Limited"), (51167, "Contabo GmbH")]
# Hosting providers that actually operate in a country (attacker VPS pinned there)
HOSTING_BY_CC: dict[str, list[tuple[int, str]]] = {
    "US": [(14061, "DigitalOcean, LLC"), (20473, "The Constant Company, LLC"), (63949, "Akamai Connected Cloud"), (16509, "Amazon.com, Inc.")],
    "NL": [(9009, "M247 Europe SRL"), (14061, "DigitalOcean, LLC"), (60781, "LeaseWeb Netherlands B.V.")],
    "DE": [(24940, "Hetzner Online GmbH"), (51167, "Contabo GmbH"), (14061, "DigitalOcean, LLC")],
    "FR": [(16276, "OVH SAS"), (12876, "SCALEWAY S.A.S.")],
    "GB": [(14061, "DigitalOcean, LLC"), (20473, "The Constant Company, LLC")],
    "SG": [(14061, "DigitalOcean, LLC"), (63949, "Akamai Connected Cloud"), (16509, "Amazon.com, Inc.")],
    "RU": [(49505, "JSC Selectel"), (9123, "TimeWeb Ltd."), (48282, "LLC VDSINA")],
    "CN": [(45090, "Shenzhen Tencent Computer Systems Company Limited"), (37963, "Hangzhou Alibaba Advertising Co.,Ltd.")],
    "HK": [(45102, "Alibaba US Technology Co., Ltd."), (132203, "Tencent Building, Kejizhongyi Avenue")],
    "KP": [(131279, "Ryugyong-dong")],
    "IR": [(16322, "Pars Online PJS"), (58224, "Iran Telecommunication Company PJS")],
    "NG": [(37282, "MAINONE CABLE COMPANY"), (29465, "MTN NIGERIA Communication limited")],
    "BR": [(262287, "Latitude.sh LTDA"), (28573, "Claro NXT Telecomunicacoes Ltda")],
    "RO": [(9009, "M247 Europe SRL")],
    "UA": [(15497, "LLC Colocall")],
}

GENERIC_ASNS = [(4134, "CHINANET-BACKBONE"), (12389, "Rostelecom"), (4837, "CHINA UNICOM China169 Backbone"),
                (7922, "Comcast Cable Communications, LLC"), (3320, "Deutsche Telekom AG")] + HOSTING_ASNS


def _h(ip: str, salt: str = "") -> int:
    return int.from_bytes(hashlib.sha256(f"{salt}{ip}".encode()).digest()[:4], "big")


class Geo:
    def __init__(self) -> None:
        self.pins: dict[str, tuple[str, tuple[int, str] | None]] = {}

    def pin(self, ip: str, cc: str, asn: tuple[int, str] | None = None) -> None:
        self.pins[str(ip)] = (cc.upper(), asn)

    def cc(self, ip: str) -> str:
        ip = str(ip)
        if ip in self.pins:
            return self.pins[ip][0]
        return WEIGHTED[_h(ip) % len(WEIGHTED)]

    def name(self, ip: str) -> str:
        cc = self.cc(ip)
        return COUNTRIES.get(cc, (cc, []))[0]

    def city(self, ip: str) -> dict:
        cc = self.cc(ip)
        cities = COUNTRIES.get(cc, (cc, [("", "", 0.0, 0.0)]))[1] or [("", "", 0.0, 0.0)]
        city, state, lat, lon = cities[_h(str(ip), "city") % len(cities)]
        return {"cc": cc, "country": COUNTRIES.get(cc, (cc,))[0], "city": city, "state": state, "lat": lat, "lon": lon}

    def asn(self, ip: str) -> tuple[int, str]:
        ip = str(ip)
        pinned = self.pins.get(ip)
        if pinned and pinned[1]:
            return pinned[1]
        pool = ISP_ASNS.get(self.cc(ip)) if pinned else None
        pool = pool or GENERIC_ASNS
        return pool[_h(ip, "asn") % len(pool)]
