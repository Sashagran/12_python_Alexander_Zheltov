import argparse
import csv
import shutil
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import matplotlib
import pyshark

matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt


def inspect_capture(path, tshark_path):
    queries = {}
    addresses = Counter()
    conversations = Counter()
    packet_count = 0
    capture = pyshark.FileCapture(str(path), keep_packets=False, tshark_path=tshark_path)
    try:
        for packet in capture:
            packet_count += 1
            network = getattr(packet, "ip", None) or getattr(packet, "ipv6", None)
            if network is None:
                continue

            source, destination = network.src, network.dst
            addresses.update({source, destination})
            protocol = packet.transport_layer or packet.highest_layer
            transport = getattr(packet, protocol.lower(), None)
            endpoints = sorted([
                (source, getattr(transport, "srcport", "")),
                (destination, getattr(transport, "dstport", "")),
            ])
            conversations[(protocol, *endpoints[0], *endpoints[1])] += 1

            dns = getattr(packet, "dns", None)
            if dns is None:
                continue
            is_response = dns.get_field_value("flags_response", raw=True)
            if is_response == "0" and hasattr(dns, "qry_name"):
                queries[packet.number] = {
                    "time_utc": datetime.fromtimestamp(float(packet.sniff_timestamp), timezone.utc),
                    "source": source,
                    "resolver": destination,
                    "domain": dns.qry_name,
                    "type": getattr(dns, "qry_type", ""),
                    "response_code": "",
                }
            elif is_response == "1":
                request = queries.get(getattr(dns, "response_to", None))
                if request is not None:
                    request["response_code"] = getattr(dns, "flags_rcode", "")
    finally:
        capture.close()
    return packet_count, list(queries.values()), addresses, conversations


def write_rows(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)


def plot_dns_activity(queries, path):
    counts = Counter(query["time_utc"].replace(second=0, microsecond=0) for query in queries)
    fig, axis = plt.subplots(figsize=(8, 3.8), layout="constrained")
    axis.set_title("DNS-запросы по минутам")
    axis.set_xlabel("Время, UTC")
    axis.set_ylabel("Запросы")
    axis.set_axisbelow(True)
    axis.grid(axis="y", alpha=0.25)
    axis.yaxis.get_major_locator().set_params(integer=True)
    if counts:
        minutes = sorted(counts)
        axis.bar(minutes, [counts[minute] for minute in minutes], width=0.7 / 1440, color="#247480")
        if minutes[-1] - minutes[0] <= timedelta(minutes=10):
            step = mdates.MinuteLocator(tz=timezone.utc)
        else:
            step = mdates.AutoDateLocator(minticks=3, maxticks=7, tz=timezone.utc)
        axis.xaxis.set_major_locator(step)
        axis.xaxis.set_major_formatter(mdates.ConciseDateFormatter(step, tz=timezone.utc))
    else:
        axis.set_xticks([])
        axis.text(0.5, 0.5, "DNS-запросов в дампе нет", ha="center", transform=axis.transAxes)
    fig.savefig(path, dpi=160)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Extract IP and DNS activity from an existing capture")
    parser.add_argument("capture", type=Path, help="PCAP or PCAPNG file")
    parser.add_argument("--output", type=Path, default=Path("results"), help="output directory")
    parser.add_argument("--tshark", help="path to TShark if it is not on PATH")
    args = parser.parse_args()
    if not args.capture.is_file():
        parser.error(f"capture file not found: {args.capture.as_posix()!a}")
    tshark = args.tshark or shutil.which("tshark")
    packet_count, queries, addresses, conversations = inspect_capture(args.capture, tshark)

    args.output.mkdir(parents=True, exist_ok=True)
    write_rows(
        args.output / "dns_queries.csv",
        ["time_utc", "source", "resolver", "domain", "type", "response_code"],
        (
            [q["time_utc"].isoformat(), q["source"], q["resolver"], q["domain"], q["type"], q["response_code"]]
            for q in queries
        ),
    )
    write_rows(args.output / "ip_addresses.csv", ["address", "packets"], addresses.most_common())
    write_rows(
        args.output / "conversations.csv",
        ["protocol", "endpoint_a_ip", "endpoint_a_port", "endpoint_b_ip", "endpoint_b_port", "packets"],
        ([*conversation, count] for conversation, count in conversations.most_common()),
    )
    plot_dns_activity(queries, args.output / "dns_by_minute.png")
    print(f"Packets: {packet_count}. DNS queries: {len(queries)}. IP addresses: {len(addresses)}. "
          f"Conversations: {len(conversations)}.")


if __name__ == "__main__":
    main()
