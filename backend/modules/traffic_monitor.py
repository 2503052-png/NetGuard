
import psutil
import time


def get_traffic_statistics(interface):

    counters = psutil.net_io_counters(pernic=True)

    if interface not in counters:
        raise ValueError("Network interface not found")

    return counters[interface]


def monitor_traffic(interface="ens33", interval=1):

    print("=" * 55)
    print("      NETGUARD - TRAFFIC MONITOR v0.2")
    print("=" * 55)

    print(f"Monitoring interface: {interface}")
    print("Press Ctrl+C to stop monitoring.\n")

    previous = get_traffic_statistics(interface)
    previous_time = time.monotonic()

    try:

        while True:

            time.sleep(interval)

            current = get_traffic_statistics(interface)
            current_time = time.monotonic()

            elapsed = current_time - previous_time

            download_speed = max(
                0, current.bytes_recv - previous.bytes_recv
            ) / elapsed / 1024

            upload_speed = max(
                0, current.bytes_sent - previous.bytes_sent
            ) / elapsed / 1024

            print(f"Download : {download_speed:.2f} KiB/s")
            print(f"Upload   : {upload_speed:.2f} KiB/s")

            print(f"Received : {current.bytes_recv / 1048576:.2f} MiB")
            print(f"Sent     : {current.bytes_sent / 1048576:.2f} MiB")

            print(f"RX Packets: {current.packets_recv}")
            print(f"TX Packets: {current.packets_sent}")

            print(f"RX Errors : {current.errin}")
            print(f"TX Errors : {current.errout}")

            print(f"RX Dropped: {current.dropin}")
            print(f"TX Dropped: {current.dropout}")

            print("-" * 55)

            previous = current
            previous_time = current_time

    except KeyboardInterrupt:

        print("\nNetGuard traffic monitoring stopped.")


if __name__ == "__main__":
    monitor_traffic()
