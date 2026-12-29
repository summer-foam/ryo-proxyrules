"""Fetch, audit, compile and validate the public Mihomo rule sets."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

import yaml

from generate_sub_template import DIRECT, INLINE, ROOT, SERVICES, generate, lines, render, workspace_configs

CUSTOM = {
    "cn-override": "direct-domain.txt", "cn-ip": "direct-ip.txt",
    "ai": "ai-domain.txt", "proxy": "proxy-domain.txt",
}
AI_DENIED = {"microsoft.com", "bing.com", "googleapis.com", "amazonaws.com"}
NO_AUTO_PROMOTE = {"ai", "telegram"}
MAX_AUTO_PROMOTED = 32
FORMATS = {"classical", "classical-yaml", "mihomo-domain", "sukka-domainset", "ipcidr"}
DOMAIN_KINDS = {"DOMAIN", "DOMAIN-SUFFIX"}
IP_KINDS = {"IP-CIDR", "IP-CIDR6"}
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", re.ASCII)
EXPECTED = {
    DIRECT: """www.12306.cn www.gov.cn www.feishu.cn chat.deepseek.com google.cn
               apple.com.cn jd.hk tmall.hk cdn-ali.content.steamchina.com wanfangdata.com.cn
               bj1.api.bing.com windowsupdate.microsoft.com dcn01.ps4.update.playstation.net
               dcn01.ps5.update.playstation.net cm.steampowered.com""".split(),
    "AI": "chatgpt.com claude.ai cursor.com grok.com trae.ai".split(),
    "Proxies": ["github.com", "x.com"],
    "YouTube": ["youtube.com"],
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def download(url):
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": "ryo-proxyrules/1"}), timeout=30) as response:
                require(response.status == 200, f"HTTP {response.status}: {url}")
                payload = response.read()
                require(payload, f"Empty response: {url}")
                return payload, {
                    "http_status": response.status,
                    "etag": response.headers.get("ETag"),
                    "last_modified": response.headers.get("Last-Modified"),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
        except (OSError, ValueError) as error:
            if attempt == 2:
                raise RuntimeError(f"Download failed: {url}: {error}") from error
            time.sleep(2 ** attempt)


def normalize_domain(value, *, sukka=False):
    prefix = "+." if value.startswith("+.") else "." if value.startswith(".") else ""
    host = value[len(prefix):].removesuffix(".").encode("idna").decode("ascii").lower()
    if len(host) > 253 or not all(LABEL.fullmatch(label) for label in host.split(".")):
        raise ValueError(f"Invalid domain: {value}")
    return ("+." if sukka and prefix == "." else prefix) + host


def parse(data, format_name, behavior):
    require(format_name in FORMATS, f"Unknown text format: {format_name}")
    source_text = data.decode("utf-8-sig")
    if format_name == "classical-yaml":
        entries = yaml.safe_load(source_text)["payload"]
        require(isinstance(entries, list), "Expected YAML payload list")
    else:
        entries = source_text.splitlines()
    result, stats = set(), Counter()
    for raw in entries:
        require(isinstance(raw, str), "Expected a string rule")
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("//", ";")):
            continue
        try:
            if format_name.startswith("classical"):
                kind, value, *_ = (part.strip() for part in line.split(","))
                if behavior == "domain" and kind in DOMAIN_KINDS:
                    term = normalize_domain(("+." if kind == "DOMAIN-SUFFIX" else "") + value)
                elif behavior == "ipcidr" and kind in IP_KINDS:
                    term = ipaddress.ip_network(value, strict=False)
                    if term.version != (6 if kind == "IP-CIDR6" else 4):
                        raise ValueError("CIDR version disagrees with rule kind")
                else:
                    stats[kind] += 1
                    continue
            elif behavior == "domain":
                term = normalize_domain(line, sukka=format_name == "sukka-domainset")
            else:
                term = ipaddress.ip_network(line, strict=False)
        except (ValueError, UnicodeError):
            stats["invalid"] += 1
            continue
        if term in result:
            stats["duplicate"] += 1
        result.add(term)
    return result, stats


def read_custom(path, behavior):
    values, stats = parse(path.read_bytes(), "mihomo-domain" if behavior == "domain" else "ipcidr", behavior)
    require(not stats, f"{path.name}: {dict(stats)}")
    return values


def parts(pattern):
    if pattern.startswith("+."):
        return pattern[2:], "suffix"
    if pattern.startswith("."):
        return pattern[1:], "children"
    return pattern, "exact"


class Trie:
    """A domain pattern can match its own root, its descendants, or both."""

    def __init__(self, patterns):
        self.root = {}
        for pattern in patterns:
            domain, kind = parts(pattern)
            node = self.root
            for label in reversed(domain.split(".")):
                node = node.setdefault(label, {})
            node.setdefault(None, {})[kind] = pattern

    def covering(self, pattern):
        """Yield rules that cover the entire input pattern."""
        domain, target = parts(pattern)
        labels = domain.split(".")[::-1]
        node = self.root
        for index, label in enumerate(labels, 1):
            node = node.get(label)
            if node is None:
                return
            for kind, match in node.get(None, {}).items():
                if kind == "suffix" or (index < len(labels) and kind == "children"):
                    yield match
                elif index == len(labels) and kind == target:
                    yield match

    def matches(self, domain):
        return next(self.covering(domain), None) is not None


def collapsed(networks):
    by_version = defaultdict(list)
    for network in networks:
        by_version[network.version].append(network)
    return {
        net for family in by_version.values() for net in ipaddress.collapse_addresses(family)
    }


def remove_covered(entries, exclusions):
    index = Trie(exclusions)
    return {rule for rule in entries if next(index.covering(rule), None) is None}


def audit(domain_sets):
    result = {}
    for cn_name in ("cn-override", "cn-direct"):
        cn = domain_sets[cn_name]
        cn_index = Trie(cn)
        override = Trie(domain_sets["cn-override"])
        for service in SERVICES:
            values = domain_sets[service]
            service_index = Trie(values)
            service_covers = {
                (domestic, foreign) for domestic in cn for foreign in service_index.covering(domestic)
            }
            domestic_covers = {
                (domestic, foreign) for foreign in values for domestic in cn_index.covering(foreign)
            }
            pairs = service_covers | domestic_covers
            # At the same root, exact and children are disjoint. All other intersecting
            # pattern pairs have a containment relation and are already in pairs.
            if not pairs:
                continue
            details = []
            for domestic, foreign in sorted(pairs):
                # The narrower pattern is the intersection.
                intersection = foreign if (domestic, foreign) in domestic_covers else domestic
                safeguarded = cn_name == "cn-override" or next(override.covering(intersection), None) is not None
                foreign_host = parts(foreign)[0]
                same_root_covered = any(
                    parts(c)[0] == foreign_host for c in cn_index.covering("." + foreign_host)
                )
                child_conflict = parts(domestic)[0].endswith("." + foreign_host) and not same_root_covered
                details.append({
                    "domestic": domestic, "service_rule": foreign, "override_covers_intersection": safeguarded,
                    "domestic_child": child_conflict,
                })
            result[f"{cn_name}/{service}"] = {
                "overlaps": len(details),
                "covered_by_override": sum(row["override_covers_intersection"] for row in details),
                "pairs": details,
            }
    return result


def invoke(mihomo, *args):
    result = subprocess.run([mihomo, *map(str, args)], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=120)
    if result.returncode:
        raise RuntimeError(f"Mihomo exited {result.returncode}:\n{result.stdout}{result.stderr}")
    return result.stdout


def dump_mrs(mihomo, path, behavior):
    text = path.with_suffix(".dump.txt")
    invoke(mihomo, "convert-ruleset", behavior, "mrs", path, text)
    # Binary mirrors are kept byte-for-byte. Their original syntax is retained by Mihomo.
    dump = text.read_text(encoding="utf-8").splitlines()
    require(dump, f"Empty MRS dump: {path.name}")
    if behavior == "ipcidr":
        return {ipaddress.ip_network(rule) for rule in dump}
    return set(dump)


def nx_delta(path, domains, networks, blocked):
    match = re.search(r"\bconst\s+my_rules\s*=\s*\[(.*?)\n\s*\];", path.read_text(encoding="utf-8-sig"), re.S)
    require(match is not None, "Could not find my_rules in nx.js")
    index = {name: Trie(entries) for name, entries in domains.items()}
    ip_sets = {name: collapsed(entries) for name, entries in networks.items()}
    values = defaultdict(set)
    seen = set()
    decisions = []
    for number, raw in enumerate(match[1].splitlines(), 1):
        raw = raw.strip()
        if not raw or raw.startswith("//") or raw == "...config.rules":
            continue
        literal = re.fullmatch(r'("(?:[^"\\]|\\.)*"),?', raw)
        require(literal is not None, f"Unexpected my_rules syntax on array line {number}")
        kind, value, action = json.loads(literal[1]).split(",")
        kept = None
        covered_by = []
        if kind in DOMAIN_KINDS:
            host = normalize_domain(value)
            rule = "+." + host if kind == "DOMAIN-SUFFIX" else host
            fingerprint = (kind, host, action)
            covered_by = [name for name, trie in index.items() if trie.matches(host)]
            if any(host == denied or host.endswith("." + denied) for denied in blocked):
                reason = "private-domain-excluded"
            elif action == "AI" and (host == "cn" or host.endswith(".cn")):
                reason = "ai-cn-excluded"
            elif fingerprint in seen:
                reason = "duplicate"
            elif f"{kind},{host},{DIRECT if action == 'DIRECT' else action}" in INLINE:
                reason = "already-inline"
            elif covered_by:
                reason = "upstream"
            elif action in {"HBO", "PlayStation", "REJECT"}:
                kept, rule = "inline-rules.txt", f"{kind},{host},{action}"
            else:
                kept = {"DIRECT": "direct-domain.txt", "AI": "ai-domain.txt", "Proxies": "proxy-domain.txt"}.get(action)
                reason = "unsupported-policy"
        elif kind in IP_KINDS:
            net = ipaddress.ip_network(value, strict=False)
            fingerprint = ("ip", str(net), action)
            covered_by = [name for name, entries in ip_sets.items()
                          if any(net.version == item.version and net.subnet_of(item) for item in entries)]
            rule = str(net)
            if covered_by:
                reason = "upstream"
            elif fingerprint in seen:
                reason = "duplicate"
            elif action == "DIRECT":
                kept = "direct-ip.txt"
            else:
                reason = "proxy-ip-excluded"
        else:
            fingerprint = (kind, value, action)
            if kind == "PROCESS-NAME" and action == "DIRECT":
                rule = f"{kind},{value},{DIRECT}"
                if rule in INLINE:
                    reason = "already-inline"
                elif fingerprint in seen:
                    reason = "duplicate"
                else:
                    kept = "inline-rules.txt"
            else:
                reason = {"DST-PORT": "bt-port-excluded", "GEOSITE": "geodata-excluded",
                          "DOMAIN-KEYWORD": "broad-keyword-excluded"}.get(kind, "unsupported-kind")
        seen.add(fingerprint)
        if kept:
            values[kept].add(rule)
            reason = kept
        # Never echo a blocked input into output or diagnostics.
        decision = {"kind": kind, "action": action, "decision": reason}
        if reason != "private-domain-excluded":
            decision["value"] = value
        if covered_by:
            decision["covered_by"] = covered_by
        decisions.append(decision)
    return values, decisions


def validate_mihomo(mihomo, config, artifacts, working):
    local = dict(config)
    local["rule-providers"] = {
        name: {"type": "file", "format": "mrs", "behavior": provider["behavior"],
               "path": (artifacts / f"{name}.mrs").as_posix()}
        for name, provider in config["rule-providers"].items()
    }
    config_path = working / "config.yaml"
    config_path.write_bytes(render(local).encode("utf-8"))
    output = invoke(mihomo, "-t", "-d", working, "-f", config_path)
    require("test is successful" in output.lower(), f"Mihomo did not confirm config validation: {output}")
    require(not re.search(r"level=(warning|error|fatal)", output, re.I), f"Mihomo config diagnostics: {output}")


def assert_routes(template, domains):
    indexes = {name: Trie(entries) for name, entries in domains.items()}
    expected = {domain: action for action, names in EXPECTED.items() for domain in names}
    expected |= {"push.apple.com": "Proxies", "ping0.cc": DIRECT}
    if "DOMAIN,www.xmind.app,REJECT" in template["rules"]:
        expected["www.xmind.app"] = "REJECT"
    assertions = {}
    errors = []
    for host, target in expected.items():
        for rule in template["rules"]:
            kind, value, *policies = rule.split(",")
            if (
                kind == "MATCH"
                or (kind == "DOMAIN" and value == host)
                or (kind == "DOMAIN-SUFFIX" and (host == value or host.endswith("." + value)))
                or (kind == "RULE-SET" and value in indexes and indexes[value].matches(host))
            ):
                actual = value if kind == "MATCH" else policies[0]
                if actual != target:
                    errors.append(f"{host}: {actual} via {rule}; expected {target}")
                assertions[host] = {"policy": actual, "rule": rule}
                break
    require(not errors, "Route assertion failures:\n" + "\n".join(errors))
    return assertions


def check_counts(counts, core, previous):
    changes = {}
    for name, spec in core.items():
        count = counts[name]
        require(count >= spec["minimum"], f"{name}: {count} below minimum {spec['minimum']}")
        old = previous["counts"][name] if previous is not None else None
        if previous is not None:
            require(isinstance(old, int) and old > 0, f"{name}: invalid baseline count")
            require(abs(count - old) * 10 <= old * 3, f"{name}: {old} -> {count} exceeds ±30%")
        changes[name] = {"previous": old, "current": count, "minimum": spec["minimum"],
                         "relative": round((count - old) / old, 6) if old is not None else None}
    return changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--nx-js", type=Path)
    parser.add_argument("--nx-report", type=Path)
    parser.add_argument("--exclude-domain", action="append", default=[])
    parser.add_argument("--write-nx-increments", action="store_true")
    parser.add_argument("--workspace", type=Path, help="Validate and update the three local configs and backup checksum")
    args = parser.parse_args()
    if not args.nx_js and (args.nx_report or args.exclude_domain or args.write_nx_increments):
        parser.error("nx import options require --nx-js")
    sources = yaml.safe_load((ROOT / "sources.yaml").read_bytes())
    core, mirrors = sources["core"], sources["mirrors"]
    version = invoke(args.mihomo, "-v")
    require(sources["mihomo"] in version.split(), f"Mihomo version mismatch: {version.strip()}")
    baseline = json.loads(args.baseline.read_bytes()) if args.baseline else None
    url_specs = [entry for spec in core.values() for entry in spec["sources"]]
    url_specs += list(mirrors.values()) + sources["exclude_download"]
    urls = list(dict.fromkeys(spec["url"] for spec in url_specs))
    with ThreadPoolExecutor(max_workers=10) as executor:
        fetched = dict(zip(urls, executor.map(download, urls), strict=True))

    upstream, domains, networks = {}, {}, {}
    for url, (_, metadata) in fetched.items():
        upstream[url] = metadata
        print(f"{metadata['http_status']} {url}", flush=True)

    def parse_source(spec, behavior):
        url = spec["url"]
        entries, stats = parse(fetched[url][0], spec["format"], behavior)
        excluded = entries.intersection(spec.get("exclude", []))
        entries.difference_update(excluded)
        if excluded:
            stats["source-exclusion"] += len(excluded)
        suffixes = tuple(
            normalize_domain(s.removeprefix("+.").removeprefix("."))
            for s in spec.get("exclude_suffixes", ())
        )
        require(behavior == "domain" or not suffixes, f"exclude_suffixes requires domain behavior: {url}")
        suffix_excluded = {
            rule for rule in entries
            if any((host := parts(rule)[0]) == s or host.endswith("." + s) for s in suffixes)
        } if suffixes else set()
        entries.difference_update(suffix_excluded)
        if suffix_excluded:
            stats["suffix-exclusion"] += len(suffix_excluded)
        require(entries or spec.get("allow_empty", False), f"No {behavior} entries: {url}")
        meta = {"format": spec["format"], "entries": len(entries), "discarded": dict(stats)}
        if excluded or suffix_excluded:
            meta["excluded"] = sorted(excluded | suffix_excluded)
        upstream[url].update(meta)
        return entries

    with tempfile.TemporaryDirectory(prefix="ryo-rules-") as temp:
        working = Path(temp)
        artifacts = working / "ruleset"
        artifacts.mkdir()
        for name, spec in mirrors.items():
            mrs = artifacts / f"{name}.mrs"
            mrs.write_bytes(fetched[spec["url"]][0])
            entries = dump_mrs(args.mihomo, mrs, spec["behavior"])
            upstream[spec["url"]].update({"format": "mrs", "entries": len(entries)})
            (domains if spec["behavior"] == "domain" else networks)[name] = entries

        for name, spec in core.items():
            behavior = spec["behavior"]
            entries = set().union(*(parse_source(source, behavior) for source in spec["sources"]))
            (domains if behavior == "domain" else networks)[name] = entries

        download_rules = set().union(*(parse_source(spec, "domain") for spec in sources["exclude_download"]))
        original_cn = domains["cn-direct"]
        domains["cn-direct"] = remove_covered(original_cn, download_rules)
        discarded = {"sukka_download": len(original_cn - domains["cn-direct"])}
        for name, filename in (("cn-direct", "exclude-from-direct.txt"), ("cn-override", "exclude-from-direct.txt"),
                               ("proxy", "exclude-from-proxy.txt")):
            original = domains[name]
            domains[name] = remove_covered(original, read_custom(ROOT / "custom" / filename, "domain"))
            discarded[f"{name}/{filename}"] = len(original - domains[name])

        increments, decisions = {}, []
        if args.nx_js:
            increments, decisions = nx_delta(args.nx_js, domains, networks, args.exclude_domain)
            stats = dict(sorted(Counter(decision["decision"] for decision in decisions).items()))
            print(f"nx.js ({len(decisions)}): {json.dumps(stats, ensure_ascii=False)}", flush=True)
            if args.nx_report:
                args.nx_report.write_text(json.dumps({"total": len(decisions), "stats": stats,
                                                       "rules": decisions}, ensure_ascii=False, indent=2),
                                          encoding="utf-8")

        custom_path = ROOT / "custom"
        for name, filename in CUSTOM.items():
            behavior = core[name]["behavior"]
            target = domains if behavior == "domain" else networks
            target[name].update(read_custom(custom_path / filename, behavior))
            extra = increments.get(filename, ())
            target[name].update(extra if behavior == "domain" else map(ipaddress.ip_network, extra))

        for rule in domains["ai"]:
            host, kind = parts(rule)
            require(
                host != "cn" and not host.endswith(".cn") and (kind == "exact" or host not in AI_DENIED),
                f"AI rule violates suffix policy: {rule}",
            )

        auto_promoted = defaultdict(list)
        pre_conflicts = audit(domains)
        for service in SERVICES:
            if service in NO_AUTO_PROMOTE:
                continue
            for row in pre_conflicts.get(f"cn-direct/{service}", {}).get("pairs", ()):
                if row["domestic_child"] and not row["override_covers_intersection"]:
                    auto_promoted[row["domestic"]].append({
                        "service": service, "service_rule": row["service_rule"],
                    })
        require(
            len(auto_promoted) <= MAX_AUTO_PROMOTED,
            f"Auto-promoted cn-override entries ({len(auto_promoted)}) exceed limit {MAX_AUTO_PROMOTED}: "
            + ", ".join(sorted(auto_promoted)),
        )
        domains["cn-override"].update(auto_promoted)

        for name, spec in core.items():
            behavior = spec["behavior"]
            target = domains if behavior == "domain" else networks
            if behavior == "ipcidr":
                target[name] = collapsed(target[name])
            text_path = working / f"{name}.txt"
            text_path.write_text("".join(f"{term}\n" for term in sorted(map(str, target[name]))),
                                 encoding="utf-8", newline="\n")
            mrs = artifacts / f"{name}.mrs"
            invoke(args.mihomo, "convert-ruleset", behavior, "text", text_path, mrs)
            target[name] = dump_mrs(args.mihomo, mrs, behavior)

        counts = {name: len(entries) for name, entries in (domains | networks).items()}
        changes = check_counts(counts, core, baseline)
        conflicts = audit(domains)
        pending_overrides = sorted({
            row["domestic"] for report in conflicts.values() for row in report["pairs"]
            if row["domestic_child"] and not row["override_covers_intersection"]
        })
        require(not pending_overrides, "CN child domains need explicit cn-override entries: "
                + ", ".join(pending_overrides))
        custom_inline = list(dict.fromkeys(lines(custom_path / "inline-rules.txt") +
                                          sorted(increments.get("inline-rules.txt", ()))))
        template = generate(sources, custom_inline)
        assertions = assert_routes(template, domains)

        # A synthetic node keeps include-all-proxies groups valid without shipping account data.
        fixture = {"proxies": [{"name": "Validation node", "type": "socks5",
                                "server": "127.0.0.1", "port": 9}], **template}
        validate_mihomo(args.mihomo, fixture, artifacts, working)
        local_outputs = workspace_configs(args.workspace, template) if args.workspace else {}
        for path, data in local_outputs.items():
            if path.suffix == ".yaml" and path.name != "sub-clash-rules.yaml":
                validate_mihomo(args.mihomo, yaml.safe_load(data), artifacts, working)
                print(f"Validated {path}", flush=True)

        (artifacts / "sub-clash-rules.yaml").write_bytes(render(template).encode("utf-8"))
        for path in artifacts.glob("*.dump.txt"):
            path.unlink()
        checksums = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                     for path in sorted(artifacts.iterdir())}
        manifest = {
            "built_at": datetime.now(timezone.utc).isoformat(),
            "mihomo": sources["mihomo"],
            "counts": counts, "core_variation": changes, "upstream": upstream,
            "discarded": discarded,
            "auto_promoted_cn_overrides": dict(sorted(auto_promoted.items())),
            "conflicts": conflicts, "route_assertions": assertions,
            "sha256": checksums,
        }
        (artifacts / "manifest.json").write_bytes(
            (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
        )
        args.output.mkdir(parents=True, exist_ok=True)
        for name in (*checksums, "manifest.json"):
            shutil.copyfile(artifacts / name, args.output / name)
        if args.write_nx_increments:
            for filename in (*CUSTOM.values(), "inline-rules.txt"):
                path = custom_path / filename
                current = lines(path)
                added = sorted(increments.get(filename, set()) - set(current))
                if added:
                    with path.open("a", encoding="utf-8", newline="\n") as stream:
                        stream.writelines(f"{term}\n" for term in added)
        for path, data in local_outputs.items():
            path.write_bytes(data)
        print(f"Compiled/mirrored {len(counts)} rule sets, {len(assertions)} routes passed, "
              f"{sum(row['overlaps'] for row in conflicts.values())} overlaps audited.", flush=True)


if __name__ == "__main__":
    main()
