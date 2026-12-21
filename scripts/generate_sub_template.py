"""Generate the subscription routing document and synchronize local configurations."""

import argparse
import hashlib
import json
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[1]
DIRECT = "🎯Direct"
FINAL = "✈️Final"

SERVICES = {
    "ai": "AI", "telegram": "Telegram", "netflix": "Netflix", "hbo": "HBO",
    "disney": "DisneyPlus", "youtube": "YouTube", "bahamut": "Bahamut",
    "mytvsuper": "MyTVSuper", "crypto": "Crypto", "tiktok": "Tiktok",
    "scholar": "Scholar", "google": "Google", "bilibili": "Bilibili",
    "apple": "Apple", "microsoft": "Microsoft", "steam": "Steam", "epic": "Epic",
    "xbox": "Xbox", "playstation": "PlayStation",
}
INLINE = [
    "DOMAIN-SUFFIX,push.apple.com,Proxies",
    f"DOMAIN-SUFFIX,ping0.cc,{DIRECT}",
    "DOMAIN,github.com,Proxies",
    *(f"PROCESS-NAME,{name},{DIRECT}" for name in (
        "Weixin.exe", "WeChat.exe", "QQ.exe", "com.tencent.mm", "com.tencent.mobileqq",
    )),
]


def lines(path):
    return [
        line.strip() for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def render(config):
    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False, width=180)


def generate(sources, extra_inline=None):
    groups = yaml.safe_load((ROOT / "custom/sub-groups.yaml").read_bytes())
    base = f"https://raw.githubusercontent.com/{sources['repository']}/release"
    providers = {
        name: {
            "type": "http", "behavior": spec["behavior"], "format": "mrs",
            "url": f"{base}/{name}.mrs", "proxy": "Proxies", "interval": 86400,
            "path": f"./ruleset/{name}.mrs",
        }
        for name, spec in (sources["core"] | sources["mirrors"]).items()
    }
    if extra_inline is None:
        extra_inline = lines(ROOT / "custom/inline-rules.txt")
    rules = [
        *INLINE, *extra_inline,
        f"RULE-SET,private-domain,{DIRECT}",
        f"RULE-SET,cn-override,{DIRECT}",
        *(f"RULE-SET,{provider},{group}" for provider, group in SERVICES.items()),
        f"RULE-SET,cn-direct,{DIRECT}",
        f"DOMAIN-SUFFIX,cn,{DIRECT}",
        "RULE-SET,proxy,Proxies",
        f"RULE-SET,private-ip,{DIRECT},no-resolve",
        "RULE-SET,telegram-ip,Telegram,no-resolve",
        f"RULE-SET,cn-ip,{DIRECT}",
        f"MATCH,{FINAL}",
    ]
    return {
        "proxy-groups": groups,
        "rule-providers": providers,
        "rules": rules,
        "dns": {
            "enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16", "fake-ip-filter-mode": "blacklist",
            "fake-ip-filter": ["rule-set:private-domain"],
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "nameserver": ["https://1.1.1.1/dns-query#Proxies", "https://8.8.8.8/dns-query#Proxies"],
            "nameserver-policy": {
                "rule-set:cn-override,cn-direct,private-domain": [
                    "https://dns.alidns.com/dns-query", "https://doh.pub/dns-query",
                ],
            },
        },
        "sniffer": {
            "enable": True, "override-destination": False,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": False},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
            "skip-domain": ["+.push.apple.com", "Mijia Cloud"],
        },
    }


def workspace_configs(workspace, template):
    outputs = {}
    routing = {key: value for key, value in template.items() if key != "proxy-groups"}
    for relative in ("nodes/halo-ix/flclash-full.yaml", "nodes/la/flclash.yaml"):
        path = workspace / relative
        original = path.read_text(encoding="utf-8-sig")
        before = yaml.safe_load(original)
        start = re.search(r"^(?:rule-providers|rules|dns|sniffer):", original, re.M)
        if start is None:
            raise ValueError(f"{path}: missing routing section")
        prefix = original[:start.start()]
        prefix = re.sub(r"(?m)^[ \t]*(?:default-selected|geodata-mode|geo-auto-update):[^\n]*\n", "", prefix)
        result = prefix.rstrip() + "\n\n" + render(routing)
        after = yaml.safe_load(result)
        if len(after["proxies"]) != 7 or after["proxies"] != before["proxies"]:
            raise ValueError(f"{path}: seven node definitions must be preserved")
        groups = [{k: v for k, v in group.items() if k != "default-selected"}
                  for group in before["proxy-groups"]]
        if len(groups) != 25 or after["proxy-groups"] != groups:
            raise ValueError(f"{path}: 25 existing groups must be preserved")
        outputs[path] = result.encode("utf-8")

    backup = workspace / "nodes/la/backup"
    template_path = backup / "templates/sub-clash-rules.yaml"
    template_bytes = render(template).encode("utf-8")
    outputs[template_path] = template_bytes
    manifest = backup / "manifest.json"
    original = manifest.read_bytes()
    relative = "templates/sub-clash-rules.yaml"
    old = json.loads(original)["sha256"][relative].encode()
    new = hashlib.sha256(template_bytes).hexdigest().encode()
    entry = rb'("templates/sub-clash-rules\.yaml"\s*:\s*")' + old + rb'(")'
    updated, changed = re.subn(entry, lambda m: m[1] + new + m[2], original)
    if changed != 1:
        raise ValueError(f"{manifest}: expected one template checksum")
    outputs[manifest] = updated
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist/sub-clash-rules.yaml")
    args = parser.parse_args()
    template = generate(yaml.safe_load((ROOT / "sources.yaml").read_bytes()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(render(template).encode("utf-8"))


if __name__ == "__main__":
    main()
