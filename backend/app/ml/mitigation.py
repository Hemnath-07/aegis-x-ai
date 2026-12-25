"""Automated mitigation rule generator (iptables, Suricata/Snort, Cloudflare WAF) & analyst narrative."""

from __future__ import annotations

from typing import Any, Dict, List


def generate_mitigation_bundle(
    predicted_label: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    protocol: str,
    confidence: float,
    is_zero_day: bool,
    top_shap: List[Dict[str, Any]],
    raw_features: Dict[str, float],
) -> Dict[str, Any]:
    """Translate top SHAP/LIME feature attributions into actionable firewall rules & plain-English summary."""
    proto_lower = (protocol or "tcp").lower()
    if proto_lower not in {"tcp", "udp", "icmp"}:
        proto_lower = "tcp"

    pkt_rate = int(round(raw_features.get("Flow Packets/s", 100.0)))
    fwd_max = int(round(raw_features.get("Fwd Packet Length Max", 512.0)))
    syn_cnt = int(round(raw_features.get("SYN Flag Count", 1.0)))
    iat_mean = raw_features.get("Flow IAT Mean", 10.0)

    if predicted_label == "BENIGN" and not is_zero_day:
        return {
            "action": "ALLOW",
            "narrative": (
                f"Flow from {src_ip} to {dst_ip}:{dst_port} ({protocol}) matches benign baseline "
                f"with {confidence * 100:.1f}% confidence. No mitigation rule required."
            ),
            "iptables": f"# No block needed — benign traffic verified ({src_ip} -> {dst_ip}:{dst_port})",
            "suricata": f"# Informational pass — {src_ip} -> {dst_ip}:{dst_port} classified BENIGN",
            "cloudflare_waf": f"// No WAF action required for {src_ip} (BENIGN flow)",
        }

    top_drivers = [item for item in top_shap if item.get("shap_value", 0.0) > 0][:3]
    if not top_drivers:
        top_drivers = top_shap[:3]

    driver_phrases = [
        f"{d['feature']} ({d.get('raw_display', d.get('raw_value', 0))}, SHAP {d['shap_value']:+.3f})"
        for d in top_drivers
    ]
    driver_summary = ", ".join(driver_phrases) if driver_phrases else "anomalous packet timing"

    sid_suffix = abs(hash(f"{src_ip}:{dst_port}:{predicted_label}")) % 899999 + 100000

    if is_zero_day or predicted_label == "Zero-Day Anomaly":
        action = "QUARANTINE_AND_INSPECT"
        iptables_rule = (
            f"iptables -I INPUT 1 -s {src_ip} -p {proto_lower} --dport {dst_port} "
            f"-m comment --comment \"AegisXAI Zero-Day Quarantine\" -j DROP"
        )
        suricata_rule = (
            f'alert {proto_lower} {src_ip} any -> {dst_ip} {dst_port} '
            f'(msg:"AegisXAI Zero-Day Novel Probe Quarantine"; '
            f'threshold:type limit, track by_src, count 1, seconds 60; '
            f'classtype:misc-attack; sid:{sid_suffix}; rev:1;)'
        )
        cf_rule = (
            f'(ip.src eq {src_ip} and dst.port eq {dst_port}) -> Action: Managed Challenge / Quarantine'
        )
        narrative = (
            f"Zero-Day Anomaly flagged on {src_ip} -> {dst_ip}:{dst_port} ({protocol}): "
            f"Tier-1 classifier confidence fell below threshold ({confidence * 100:.1f}%), while the "
            f"Benign-only Isolation Forest detected out-of-distribution behavior driven by {driver_summary}."
        )
    elif predicted_label == "DDoS":
        action = "RATE_LIMIT_AND_DROP"
        burst = max(20, min(200, pkt_rate // 1000))
        iptables_rule = (
            f"iptables -A INPUT -s {src_ip} -p {proto_lower} --dport {dst_port} "
            f"-m hashlimit --hashlimit-name aegis_ddos --hashlimit-above 25/sec "
            f"--hashlimit-burst {burst} --hashlimit-mode srcip -j DROP"
        )
        suricata_rule = (
            f'drop {proto_lower} {src_ip} any -> {dst_ip} {dst_port} '
            f'(msg:"AegisXAI DDoS Volumetric Flood (pkt_rate={pkt_rate}/s, syn={syn_cnt})"; '
            f'flags:S; threshold:type both, track by_src, count 20, seconds 1; '
            f'classtype:attempted-dos; sid:{sid_suffix}; rev:1;)'
        )
        cf_rule = (
            f'(ip.src eq {src_ip} and cf.threat_score gt 15) -> Action: Block (DDoS Rate Limit on Port {dst_port})'
        )
        narrative = (
            f"High-rate DDoS flood detected from {src_ip} targeting port {dst_port} ({confidence * 100:.1f}% confidence). "
            f"TreeSHAP highlights {driver_summary} with Flow IAT Mean={iat_mean:.4f} ms and {pkt_rate:,} pkts/s."
        )
    elif predicted_label == "PortScan":
        action = "BLOCK_SCANNER"
        iptables_rule = (
            f"iptables -A INPUT -s {src_ip} -p tcp --tcp-flags ALL SYN -m recent --name portscan --set; "
            f"iptables -A INPUT -s {src_ip} -m recent --name portscan --update --seconds 30 --hitcount 5 -j DROP"
        )
        suricata_rule = (
            f'drop tcp {src_ip} any -> {dst_ip} any '
            f'(msg:"AegisXAI Stealth PortScan Sweep"; flags:S; '
            f'detection_filter:track by_src, count 10, seconds 5; '
            f'classtype:attempted-recon; sid:{sid_suffix}; rev:1;)'
        )
        cf_rule = (
            f'(ip.src eq {src_ip}) -> Action: Block (Port Reconnaissance Sweep)'
        )
        narrative = (
            f"Stealth PortScan probe from {src_ip} against {dst_ip}:{dst_port} ({confidence * 100:.1f}% confidence). "
            f"Minimal payload size (Fwd Max={fwd_max}B) combined with {driver_summary} indicates active reconnaissance."
        )
    elif predicted_label == "BruteForce":
        action = "BLOCK_AUTH_BURST"
        iptables_rule = (
            f"iptables -A INPUT -s {src_ip} -p tcp --dport {dst_port} -m state --state NEW "
            f"-m recent --set --name auth_bf; "
            f"iptables -A INPUT -s {src_ip} -p tcp --dport {dst_port} -m state --state NEW "
            f"-m recent --update --seconds 60 --hitcount 6 -j DROP"
        )
        suricata_rule = (
            f'drop tcp {src_ip} any -> {dst_ip} {dst_port} '
            f'(msg:"AegisXAI Credential BruteForce Burst on port {dst_port}"; '
            f'threshold:type threshold, track by_src, count 6, seconds 60; '
            f'classtype:attempted-user; sid:{sid_suffix}; rev:1;)'
        )
        cf_rule = (
            f'(ip.src eq {src_ip} and dst.port eq {dst_port}) -> Action: Block (Credential Stuffing / Brute Force)'
        )
        narrative = (
            f"Credential BruteForce burst detected from {src_ip} targeting service port {dst_port} ({confidence * 100:.1f}% confidence). "
            f"Primary TreeSHAP indicators: {driver_summary}."
        )
    elif predicted_label == "Botnet":
        action = "SINKHOLE_C2"
        iptables_rule = (
            f"iptables -A OUTPUT -d {dst_ip} -p {proto_lower} --dport {dst_port} -j DROP; "
            f"iptables -A INPUT -s {src_ip} -j DROP"
        )
        suricata_rule = (
            f'drop {proto_lower} {src_ip} any -> {dst_ip} {dst_port} '
            f'(msg:"AegisXAI Botnet C2 Periodic Beaconing"; '
            f'classtype:trojan-activity; sid:{sid_suffix}; rev:1;)'
        )
        cf_rule = (
            f'(ip.src eq {src_ip} or ip.dst eq {dst_ip}) -> Action: Block (Botnet C2 Beacon)'
        )
        narrative = (
            f"Botnet C2 beaconing pattern observed between {src_ip} and {dst_ip}:{dst_port} ({confidence * 100:.1f}% confidence). "
            f"Low inter-arrival jitter and {driver_summary} match automated command-and-control traffic."
        )
    else:  # WebAttack
        action = "WAF_BLOCK_PAYLOAD"
        iptables_rule = (
            f"iptables -A INPUT -s {src_ip} -p tcp --dport {dst_port} "
            f"-m length --length {max(64, fwd_max - 100)}:1500 -j DROP"
        )
        suricata_rule = (
            f'drop tcp {src_ip} any -> {dst_ip} {dst_port} '
            f'(msg:"AegisXAI WebAttack Payload Anomaly (Fwd Max={fwd_max}B)"; '
            f'flow:established,to_server; dsize:>{max(300, fwd_max - 120)}; '
            f'classtype:web-application-attack; sid:{sid_suffix}; rev:1;)'
        )
        cf_rule = (
            f'(ip.src eq {src_ip} and http.request.body.size gt {max(256, fwd_max - 150)}) -> Action: Block (WAF Anomaly)'
        )
        narrative = (
            f"WebAttack payload anomaly detected from {src_ip} toward {dst_ip}:{dst_port} ({confidence * 100:.1f}% confidence). "
            f"Driven by {driver_summary}."
        )

    return {
        "action": action,
        "narrative": narrative,
        "iptables": iptables_rule,
        "suricata": suricata_rule,
        "cloudflare_waf": cf_rule,
    }
