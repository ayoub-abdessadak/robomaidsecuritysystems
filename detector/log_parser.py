from collections import namedtuple
from elastic.elastic import ElasticCommunicator
from dotenv import load_dotenv
from datetime import datetime
import os

load_dotenv()

class LogParser:


    LOG = namedtuple("Log", ["timestamp","robot_id","run_id","modus","ruimte","object","zekerheid","id","index_name"])

    def __init__(self, index_name: str, mapper: dict):
        self.index_name = index_name
        self.log_mapper = mapper
        self.communicator = ElasticCommunicator(
            host=os.getenv("ELASTIC_HOST"),
            api_key=os.getenv("ELASTIC_API_KEY")
        )

    def __make_log(self, document: dict):
        return self.LOG(*[document[self.log_mapper[field]] for field in self.LOG._fields])

    def parse_ts(self, ts: str):
        return datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S')
    
    def _parse_float(self, num: str):
        return float(num)

    def parse_logs(self, results: list):
        logs = []
        for document in results:
            doc_index, doc_id, document = document["_index"], document["_id"], document["_source"]
            document["id"] = doc_id
            document["index_name"] = doc_index
            document[self.log_mapper["timestamp"]] = self.parse_ts(document[self.log_mapper["timestamp"]])
            document[self.log_mapper["zekerheid"]] = self._parse_float(document[self.log_mapper["zekerheid"]])
            log = self.__make_log(
                document=document,
            )
            logs.append(log)
        return logs

    def group_logs(self, logs: list) -> list[list[LOG]]:
        run_robot_pairs = set((log.run_id, log.robot_id) for log in logs)
        runs = {}
        for run_id, robot_id in run_robot_pairs:
            runs[run_id] = {
                "robot": robot_id
            }
            _query = {
                "bool": {
                    "must": [
                        {"term": {"column3.keyword": str(run_id)}},
                        {"term": {"column2.keyword": str(robot_id)}},
                    ]
                }
            }
            response = self.communicator.search(
                index_name=self.index_name,
                query=_query,
                size=500
            )
            results = response["hits"]["hits"]
            runs[run_id]["logs"] = self.parse_logs(results=results)
        return runs

    def get_logs(self) -> list[LOG]:
        _query = {
            "bool": {
                "must_not": [
                    {"term": {"analyzed": True}}
                ]
            }
        }
        response = self.communicator.search(
            index_name=self.index_name,
            query=_query,
            size=250
        )
        results = response["hits"]["hits"]
        if len(results):
            logs = self.parse_logs(results=results)
            return self.group_logs(logs=logs)
        return []