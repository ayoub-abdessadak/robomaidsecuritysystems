import json
import sentry_sdk
import os
from dotenv import load_dotenv
from detector.detector import ThreatDetector
import argparse
import sys

load_dotenv()

sentry_sdk.init(
    dsn=os.getenv("SENTRY"),
    send_default_pii=True,
)

class CheckThreats:

    def __init__(self, log_index: str, detection_index: str):
        self.threat_detector = ThreatDetector(log_index=log_index, detection_index=detection_index)

    def get_status(self) -> bool:
        file = open("status.json", "r", encoding="utf-8")
        status = json.load(file)
        file.close()
        return status["running"]

    def update_status(self, status: bool):
        with open("status.json", "w", encoding="utf-8") as status_file:
            json.dump({"running": status}, status_file)

    def run(self):
            if self.get_status():
                sys.exit()
            else:
                self.update_status(status=True)
                try:
                    self.threat_detector.analyze_threats()
                except Exception as E:
                    sentry_sdk.capture_exception(E)
                self.update_status(status=False)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check for threats using ThreatDetector.")
    parser.add_argument('--logindex', type=str, required=True, help="Index name to check threats from.")
    parser.add_argument('--detectionindex', type=str, required=True, help="Index name to write threats to.")
    args = parser.parse_args()
    ct = CheckThreats(log_index=args.logindex, detection_index=args.detectionindex,)
    ct.run()