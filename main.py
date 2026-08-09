# main.py
# PYShield main controller

import time
import threading
from rich.live import Live
from Detector import Detector
from response import  handle_event
from TUI import create_dashboard
from config import THRESHOLD, WINDOW_SECONDS


def main():

    # Create detector object
    detector = Detector(
        threshold=THRESHOLD,
        window=WINDOW_SECONDS,
        event_callback=handle_event
    )


    # Start packet monitoring in background
    detector_thread = threading.Thread(
        target=detector.start,
        daemon=True
    )

    detector_thread.start()


    # Start live dashboard
    with Live(refresh_per_second=4, screen=True) as live:
        while True:
            stats = detector.get_stats()

            dashboard = create_dashboard(
                stats["total_packets"],
                stats["unique_ips"]
            )

            live.update(dashboard)

            time.sleep(0.55)


if __name__ == "__main__":
    main()
