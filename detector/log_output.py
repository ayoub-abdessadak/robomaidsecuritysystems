from collections import namedtuple
from elastic.elastic import ElasticCommunicator
from dotenv import load_dotenv
from detector.log_parser import LogParser
import os

load_dotenv()

class LogOutput:

    DETECTION = namedtuple("Detection", ["run_id", "robot_id", "reason"])
    ALERT = namedtuple("Alert", ["detection_id", "impact"])
    
    def __init__(self, index_name: str):
        self.index_name = index_name
        self.communicator = ElasticCommunicator(
            host=os.getenv("ELASTIC_HOST"),
            api_key=os.getenv("ELASTIC_API_KEY")
        )

    def _store_alert(self, detection_id: str, analyzed_logs: dict):
        alert = self.ALERT(detection_id=detection_id, impact=analyzed_logs["impact"])
        alert_d = alert._asdict()
        alert_d["type"] = "alert"
        self.communicator.add_document(self.index_name, document=alert_d)

    def _store_detection(self, analyzed_logs, robot_id, run_id):
        detection = self.DETECTION(robot_id=robot_id, run_id=run_id, reason=analyzed_logs["reason"])
        detection_d = detection._asdict()
        detection_d["type"] = "detection"
        response = self.communicator.add_document(self.index_name, document=detection._asdict())
        detection_id = response.body["_id"]
        if analyzed_logs["dangerous"]:
            self._store_alert(detection_id=detection_id, analyzed_logs=analyzed_logs)