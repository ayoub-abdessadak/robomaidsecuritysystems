import json
from detector.log_parser import LogParser
from detector.log_output import LogOutput
from detector.mapper import robot_logs_mapper
from datetime import datetime

class ThreatDetector:

    def __init__(self, log_index: str, detection_index: str):
        self.log_index = log_index
        self.detection_index = detection_index
        self.log_parser = LogParser(index_name=log_index, mapper=robot_logs_mapper)
        self.log_output = LogOutput(index_name=detection_index)

    def __static_detection_rules(self, logs: list[LogParser.LOG]) -> dict:
        # Laad relevante drempels en config
        if not hasattr(self, "config"):
            self.__load_config()
        waardevolle_objecten = [w.lower() for w in self.config["waardevolle_objecten"]]
        max_waardevolle = int(self.config["max_waardevolle_per_run"])
        min_zekerheid_waardevol = float(self.config["min_zekerheid_waardevol"])
        boris_naam = self.config["boris_naam"]
        boris_min_events = int(self.config["boris_min_events"])

        REASONS = []
        suspicious = False
        dangerous = False
        impact = 0

        # Verzamel info uit logs
        waardevol_count = 0
        waardevol_logs = []
        silent_at_night_waardevol = []
        hoge_zekerheid_waardevol = []
        hoge_zekerheid_waardevol_dag = []
        modus_sequence = []
        object_times = []
        ruimte_bezoeken = {}
        boris_count = 0

        # Hulpje: is waardevol?
        def is_waardevol(obj):
            return str(obj).strip().lower() in waardevolle_objecten

        # Hulpje: nacht?
        def is_night_fn(dt: datetime):
            return self.__is_night(dt)

        prev_log = None
        for log in logs:
            # Typische entries: timestamp/ruimte/object/zekerheid/modus/...
            try:
                tijd = datetime.fromisoformat(log.timestamp)
            except Exception:
                tijd = log.timestamp
            ruimte = getattr(log, "ruimte", None)
            obj = getattr(log, "object", None)
            zekerheid = float(getattr(log, "zekerheid", 0.0))
            modus = str(getattr(log, "modus", "")).lower()

            # track modus voor regel 6
            modus_sequence.append(modus)

            # verzamel kamermetingen voor regel 8
            if ruimte is not None:
                if ruimte not in ruimte_bezoeken:
                    ruimte_bezoeken[ruimte] = []
                ruimte_bezoeken[ruimte].append(tijd)

            # Regel 4 - Boris gezien?
            if obj and str(obj).strip() == boris_naam:
                boris_count += 1

            # Waardevolle objecten
            if obj and is_waardevol(obj):
                waardevol_count += 1
                waardevol_logs.append((tijd, log))
                if zekerheid >= min_zekerheid_waardevol:
                    hoge_zekerheid_waardevol.append((tijd, log))
                    # Regel 5 apart verzamelen: alleen als het NIET nacht is
                    if not is_night_fn(tijd):
                        hoge_zekerheid_waardevol_dag.append((tijd, log))
                # Regel 1: stil en nacht en hoge zekerheid waardevol
                if modus == self.config["modus_stil"] and is_night_fn(tijd) and zekerheid >= min_zekerheid_waardevol:
                    silent_at_night_waardevol.append((tijd, log))
            prev_log = log

        # ---- REGEL 1 ----
        if len(silent_at_night_waardevol) > 0:
            REASONS.append("Waardevol object met hoge zekerheid gedetecteerd in modus STIL tijdens de nacht (Regel 1)")
            suspicious = True
            dangerous = True
            impact += 3

        # ---- REGEL 2 ----
        if waardevol_count > max_waardevolle:
            REASONS.append(f"Er zijn {waardevol_count} waardevolle objecten gevonden, meer dan maximaal toegestaan {max_waardevolle} (Regel 2)")
            suspicious = True
            dangerous = True
            impact += 2

        # ---- REGEL 3 ----
        if any((float(getattr(logx, "zekerheid", 0.0)) >= min_zekerheid_waardevol for (t, logx) in hoge_zekerheid_waardevol)):
            REASONS.append("Hoge zekerheid op waardevolle object(en) (Regel 3)")
            suspicious = True
            impact += 1

        # ---- REGEL 4 ----
        if boris_count < boris_min_events:
            REASONS.append(f"Boris {boris_count}x geobserveerd, minder dan vereist ({boris_min_events}) (Regel 4)")
            suspicious = True
            impact += 2

        # ---- REGEL 5 ----
        if len(hoge_zekerheid_waardevol_dag) > 0:
            REASONS.append("Overdag is een waardevol object met hoge zekerheid gedetecteerd (Regel 5)")
            suspicious = True
            impact += 1

        # ---- REGEL 6 ----
        # ongebruikelijke moduscombinatie: STIL/Normaal afgewisseld
        if len(set(modus_sequence)) > 1:
            combi = tuple(modus_sequence)
            # simpeler: wisseling stil/normaal in run? (zoek afwisseling)
            for i in range(1, len(modus_sequence)):
                if modus_sequence[i] != modus_sequence[i-1]:
                    REASONS.append("Ongebruikelijke moduscombinatie binnen een run (Regel 6)")
                    suspicious = True
                    impact += 1
                    break

        # ---- REGEL 7 ----
        # Snel meerdere waardevolle objecten na elkaar (binnen 30s bijv.)
        if len(waardevol_logs) >= 2:
            tijden = sorted([t for t, l in waardevol_logs])
            for i in range(1, len(tijden)):
                delta = (tijden[i] - tijden[i-1]).total_seconds()
                if delta < 30:
                    REASONS.append("Snel meerdere waardevolle objecten achter elkaar gevonden (Regel 7)")
                    suspicious = True
                    impact += 1
                    break

        # ---- REGEL 8 ----
        # Herhaalde bezoeken aan dezelfde kamer (bv >2)
        for ruimte, bezoeken in ruimte_bezoeken.items():
            if len(bezoeken) > 2:
                REASONS.append(f"Herhaalde bezoeken aan kamer '{ruimte}' ({len(bezoeken)}x) (Regel 8)")
                suspicious = True
                impact += 1

        if REASONS == []:
            REASONS.append("Geen verdachte situatie gedetecteerd op basis van vaste regels.")

        return {
            "suspicious": suspicious,
            "dangerous": dangerous,
            "reason": "; ".join(REASONS),
            "impact": impact
        }

    def __load_config(self):
        with open("detector/config.json", "r") as config_file:
            self.config = json.load(config_file)

    def __is_night(self, timestamp: datetime) -> bool:
        """Determines if a given timestamp falls during the night according to the configuration."""
        night_start = datetime.strptime(self.config["nacht_start"], "%H:%M").time()
        night_end = datetime.strptime(self.config["nacht_einde"], "%H:%M").time()
        t = timestamp.time()
        # Night can span over midnight (e.g., 22:00 - 06:00)
        if night_start < night_end:
            return night_start <= t < night_end
        else:
            return t >= night_start or t < night_end

    def __is_suspicious(self, logs: list[LogParser.LOG]) -> dict:
        return self.__static_detection_rules(logs=logs)

    def mark_logs_as_analyzed(self, logs: list):
        for log in logs:
            print(self.log_output.communicator.update_document(
                index_name=self.log_index,
                document_id=log.id, 
                document={
                        "doc": {
                            "analyzed": True
                        }
                    }
            ))

    def analyze_threats(self):
        self.__load_config()
        runs: dict = self.log_parser.get_logs()
        for run in runs:
            logs = runs[run]["logs"]
            analyzed_logs = self.__is_suspicious(logs=logs)
            if analyzed_logs["suspicious"]:
                self.log_output._store_detection(analyzed_logs=analyzed_logs, robot_id=runs[run]["robot"], run_id=run)
            self.mark_logs_as_analyzed(logs=logs)
