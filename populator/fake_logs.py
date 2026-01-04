from faker import Faker
from datetime import datetime, timedelta, time as dt_time
from populator.data import ruimtes, objecten, mouds
from uuid import uuid4
import argparse
import json
import random
import csv
import os
import sentry_sdk
from dotenv import load_dotenv

load_dotenv()

sentry_sdk.init(
    dsn=os.getenv("SENTRY"),
    send_default_pii=True,
)

# --- Config laden ---
with open(os.path.join(os.path.dirname(__file__), "../detector/config.json"), encoding="utf-8") as f:
    config = json.load(f)

WAARDEVOLLE_OBJECTEN = [w.lower() for w in config["waardevolle_objecten"]]
NACHT_START = [int(x) for x in config["nacht_start"].split(":")]
NACHT_ENDE = [int(x) for x in config["nacht_einde"].split(":")]
MODUS_NORMAAL = config["modus_normaal"]
MODUS_STIL = config["modus_stil"]
MAX_WAARDEVOLLE_PER_RUN = int(config["max_waardevolle_per_run"])
MIN_ZEKERHEID_WAARDEVOL = float(config["min_zekerheid_waardevol"])
BORIS_NAAM = config["boris_naam"]
BORIS_MIN_EVENTS = int(config["boris_min_events"])

min_zekerheid = 0.60
max_zekerheid = 1.00

columns = ["timestamp", "robot_id", "run_id", "modus", "ruimte", "object", "zekerheid"]

fake = Faker()

def is_night(dt: datetime) -> bool:
    t = dt.time()
    night_start = dt_time(*NACHT_START)
    night_end = dt_time(*NACHT_ENDE)
    if night_start < night_end:
        return night_start <= t < night_end
    else:
        return t >= night_start or t < night_end

def get_modus_for_run(start_time: datetime):
    # Overdag meestal normaal, 's nachts soms stil (vaak de hele run)
    if is_night(start_time):
        return MODUS_STIL if random.random() < 0.7 and MODUS_STIL in mouds else MODUS_NORMAAL
    else:
        return MODUS_NORMAAL if MODUS_NORMAAL in mouds else random.choice(mouds)

# Helper om te bepalen of een object waardevol is
def is_waardevol(obj):
    return obj.lower() in WAARDEVOLLE_OBJECTEN

# Unieke moduscombinatie toevoegen voor regel 6
UNGEWONE_MODUS_COMBINATIES = [
    (MODUS_STIL, MODUS_NORMAAL), (MODUS_NORMAAL, MODUS_STIL)
]

class FakeLogs:
    def __init__(self, robot_logs_path: str):
        self.rl_path = robot_logs_path
        self.robots_json_path = "/var/log/robomaidsecurity/robots.json"
    
    def _get_csv_path(self, date: datetime.date, robot_id: str) -> str:
        date_str = date.strftime("%Y-%m-%d")
        filename = f"runlog_{date_str}_{robot_id}.csv"
        return os.path.join(self.rl_path, filename)

    def _load_robots(self):
        try:
            with open(self.robots_json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data.get("robots", [])
        except FileNotFoundError:
            return []
    
    def _get_random_time_of_day(self, date: datetime):
        hour_ranges = [
            (6, 12),
            (12, 18),
            (18, 22),
            (22, 24),
            (0, 6)
        ]
        start_hour, end_hour = random.choice(hour_ranges)
        hour = random.randint(start_hour, end_hour-1) if start_hour < end_hour else random.randint(start_hour, 23)
        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        return date.replace(hour=hour, minute=minute, second=second)

    def _make_threat_logs_for_regelgroep(self, robot_id, run_id, run_start, night=True):
        logs = []

        # Threat for Regel 1 (stil, nacht, waardevol, hoge zekerheid)
        current_time = run_start
        modus = MODUS_STIL
        # 2 waardevolle objecten hoog zeker
        waard_objs = random.sample(WAARDEVOLLE_OBJECTEN, 2)
        for obj in waard_objs:
            log_entry = {
                "timestamp": current_time.isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": modus,
                "ruimte": random.choice(ruimtes),
                "object": obj,
                "zekerheid": round(random.uniform(MIN_ZEKERHEID_WAARDEVOL, max_zekerheid), 2)
            }
            logs.append(log_entry)
            current_time += timedelta(seconds=random.randint(10, 30))
        
        # Rest aanmaken als niet waardevol en lagere zekerheid
        for _ in range(2):
            niet_waard = random.choice([o for o in objecten if o.lower() not in WAARDEVOLLE_OBJECTEN])
            log_entry = {
                "timestamp": current_time.isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": modus,
                "ruimte": random.choice(ruimtes),
                "object": niet_waard,
                "zekerheid": round(random.uniform(min_zekerheid, 0.8), 2)
            }
            logs.append(log_entry)
            current_time += timedelta(seconds=random.randint(10, 30))
        
        return logs

    def _make_threat_logs_regel2(self, robot_id, run_id, run_start):
        # Threat for Regel 2: Meer dan max waardevolle per run
        logs = []
        current_time = run_start
        modus = MODUS_NORMAAL
        aantal_waardevol = MAX_WAARDEVOLLE_PER_RUN + random.randint(1, 3)
        waardevol_objects = random.choices(WAARDEVOLLE_OBJECTEN, k=aantal_waardevol)
        for obj in waardevol_objects:
            log_entry = {
                "timestamp": current_time.isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": modus,
                "ruimte": random.choice(ruimtes),
                "object": obj,
                "zekerheid": round(random.uniform(0.8, max_zekerheid), 2)
            }
            logs.append(log_entry)
            current_time += timedelta(seconds=random.randint(20, 40))
        return logs

    def _make_threat_logs_regel3(self, robot_id, run_id, run_start):
        # Threat for Regel 3: Hoge zekerheid waardevolle objecten
        logs = []
        current_time = run_start
        modus = MODUS_NORMAAL
        obj = random.choice(WAARDEVOLLE_OBJECTEN)
        for _ in range(2):
            log_entry = {
                "timestamp": current_time.isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": modus,
                "ruimte": random.choice(ruimtes),
                "object": obj,
                "zekerheid": 1.0
            }
            logs.append(log_entry)
            current_time += timedelta(seconds=random.randint(10, 25))
        return logs

    def _make_threat_logs_regel4(self, robot_id, run_id, run_start):
        # Regel 4: Boris te weinig geobserveerd
        logs = []
        current_time = run_start
        modus = MODUS_NORMAAL
        # Minder dan boris_min_events
        for _ in range(random.randint(0, BORIS_MIN_EVENTS - 1)):
            log_entry = {
                "timestamp": current_time.isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": modus,
                "ruimte": random.choice(ruimtes),
                "object": BORIS_NAAM,
                "zekerheid": round(random.uniform(min_zekerheid, 0.95), 2)
            }
            logs.append(log_entry)
            current_time += timedelta(seconds=random.randint(30, 90))
        return logs

    def _make_threat_logs_regel5(self, robot_id, run_id, run_start):
        # Regel 5: Waardevol overdag met hoge zekerheid
        logs = []
        current_time = run_start
        modus = MODUS_NORMAAL
        obj = random.choice(WAARDEVOLLE_OBJECTEN)
        log_entry = {
            "timestamp": current_time.isoformat(),
            "robot_id": robot_id,
            "run_id": run_id,
            "modus": modus,
            "ruimte": random.choice(ruimtes),
            "object": obj,
            "zekerheid": round(random.uniform(MIN_ZEKERHEID_WAARDEVOL, 1.0), 2)
        }
        logs.append(log_entry)
        # En wat niet-waardevol toevoegen
        for _ in range(2):
            nonobj = random.choice([o for o in objecten if o.lower() not in WAARDEVOLLE_OBJECTEN])
            l2 = {
                "timestamp": (current_time + timedelta(seconds=random.randint(10, 40))).isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": modus,
                "ruimte": random.choice(ruimtes),
                "object": nonobj,
                "zekerheid": round(random.uniform(min_zekerheid, 0.8), 2)
            }
            logs.append(l2)
        return logs
    
    def _make_threat_logs_regel6(self, robot_id, run_id, run_start):
        # Regel 6: ongebruikelijke modus combinatie
        logs = []
        current_time = run_start
        # First half normaal, second half stil
        tijdsplits = random.randint(2,3)
        for i in range(tijdsplits):
            log_entry = {
                "timestamp": (current_time).isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": MODUS_NORMAAL if i < tijdsplits//2 else MODUS_STIL,
                "ruimte": random.choice(ruimtes),
                "object": random.choice(objecten),
                "zekerheid": round(random.uniform(min_zekerheid, 0.85), 2)
            }
            logs.append(log_entry)
            current_time += timedelta(minutes=1)
        return logs

    def _make_threat_logs_regel7(self, robot_id, run_id, run_start):
        # Regel 7: Snel meerdere waardevolle achter elkaar
        logs = []
        current_time = run_start
        for obj in random.choices(WAARDEVOLLE_OBJECTEN, k=3):
            log_entry = {
                "timestamp": current_time.isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": MODUS_NORMAAL,
                "ruimte": random.choice(ruimtes),
                "object": obj,
                "zekerheid": round(random.uniform(MIN_ZEKERHEID_WAARDEVOL, max_zekerheid), 2)
            }
            logs.append(log_entry)
            current_time += timedelta(seconds=random.randint(5, 15))
        return logs

    def _make_threat_logs_regel8(self, robot_id, run_id, run_start):
        # Regel 8: Herhaalde bezoeken aan dezelfde kamer
        logs = []
        current_time = run_start
        room = random.choice(ruimtes)
        for _ in range(3):
            log_entry = {
                "timestamp": current_time.isoformat(),
                "robot_id": robot_id,
                "run_id": run_id,
                "modus": MODUS_NORMAAL,
                "ruimte": room,
                "object": random.choice(objecten),
                "zekerheid": round(random.uniform(min_zekerheid, 0.95), 2)
            }
            logs.append(log_entry)
            current_time += timedelta(seconds=random.randint(10, 30))
        return logs

    def _generate_threat_run(self, robot_id: str, run_id: str, start_time: datetime):
        # Selecteer willekeurige regel om te simuleren
        threat_generators = [
            self._make_threat_logs_for_regelgroep,
            self._make_threat_logs_regel2,
            self._make_threat_logs_regel3,
            self._make_threat_logs_regel4,
            self._make_threat_logs_regel5,
            self._make_threat_logs_regel6,
            self._make_threat_logs_regel7,
            self._make_threat_logs_regel8
        ]
        # Random pick rule
        threat_fn = random.choice(threat_generators)
        if threat_fn == self._make_threat_logs_for_regelgroep:
            return threat_fn(robot_id, run_id, start_time, night=True)
        else:
            return threat_fn(robot_id, run_id, start_time)

    def _generate_run_logs(self, robot_id: str, run_id: str, start_time: datetime, duration_hours: float, as_threat=False):
        if not as_threat:
            # Normal run
            logs = []
            end_time = start_time + timedelta(hours=duration_hours)
            current_time = start_time
            modus = get_modus_for_run(start_time)
            while current_time < end_time:
                ruimte = random.choice(ruimtes)
                object_detected = random.choice(objecten)
                zekerheid = round(random.uniform(min_zekerheid, max_zekerheid), 2)
                log_entry = {
                    "timestamp": current_time.isoformat(),
                    "robot_id": robot_id,
                    "run_id": run_id,
                    "modus": modus,
                    "ruimte": ruimte,
                    "object": object_detected,
                    "zekerheid": zekerheid
                }
                logs.append(log_entry)
                current_time += timedelta(seconds=random.randint(10, 30))
            return logs
        else:
            # Threat simulation run!
            return self._generate_threat_run(robot_id, run_id, start_time)
        
    def create_robots(self, amount: int = 10000):
        print("creating robots")
        robots = []
        for _ in range(amount):
            robots.append(str(uuid4()))
        with open("/var/log/robomaidsecurity/robots.json", "w", encoding="utf-8") as robot_file:
            json.dump({"robots": robots}, robot_file)

    def fill_old_logs(self, start_from: datetime, threat_runs_frac=0.1):
        """Fill historical logs starting from start_from date until today, include some threat runs."""
        robots = self._load_robots()
        if not robots:
            print("No robots found. Please create robots first.")
            return

        os.makedirs(self.rl_path, exist_ok=True)
        current_date = start_from.date()
        today = datetime.now().date()
        run_counter = 1
        total_logs = 0
        total_files = 0

        while current_date <= today:
            logs_by_file = {}
            robots_running_today = random.sample(robots, k=random.randint(max(1, len(robots)//10), max(1, len(robots)//3)))
            for robot_id in robots_running_today:
                duration_hours = random.uniform(1.0, 4.0)
                run_start = self._get_random_time_of_day(datetime.combine(current_date, datetime.min.time()))
                run_id = f"run-{run_counter}"
                run_counter += 1
                # Met kans threat run
                as_threat = random.random() < threat_runs_frac
                run_logs = self._generate_run_logs(robot_id, run_id, run_start, duration_hours, as_threat=as_threat)
                
                run_logs_day = []
                for log_entry in run_logs:
                    log_date = datetime.fromisoformat(log_entry["timestamp"]).date()
                    if log_date == current_date:
                        run_logs_day.append(log_entry)
                if run_logs_day:
                    file_key = (current_date, robot_id)
                    if file_key not in logs_by_file:
                        logs_by_file[file_key] = []
                    logs_by_file[file_key].extend(run_logs_day)
            for (date, robot_id), logs in logs_by_file.items():
                csv_path = self._get_csv_path(date, robot_id)
                file_exists = os.path.exists(csv_path)
                with open(csv_path, "a", newline="", encoding="utf-8") as csvfile:
                    writer = csv.DictWriter(csvfile, fieldnames=columns)
                    if not file_exists:
                        writer.writeheader()
                    writer.writerows(logs)
                total_logs += len(logs)
                total_files += 1 if logs else 0
            current_date += timedelta(days=1)
        print(f"Generated {total_logs} historical log entries (incl. threats) from {start_from.date()} to {today} in {total_files} files")

    def create_new_logs(self, include_threat_run=True):
        """Create new logs for random robots for past 30s, include option to insert threat."""
        robots = self._load_robots()
        if not robots:
            print("No robots found. Please create robots first.")
            return

        now = datetime.now()
        today = now.date()

        num_robots = random.randint(1, min(10, len(robots)))
        selected_robots = random.sample(robots, k=num_robots)

        logs_by_robot = {}

        for robot_id in selected_robots:
            is_threat = include_threat_run and (random.random() < 0.33)
            run_id = f"run-{uuid4().hex[:8]}"
            if not is_threat:
                num_observations = random.randint(1, 5)
                modus = get_modus_for_run(now)
                robot_logs = []
                for _ in range(num_observations):
                    seconds_ago = random.uniform(0, 30)
                    observation_time = now - timedelta(seconds=seconds_ago)
                    ruimte = random.choice(ruimtes)
                    object_detected = random.choice(objecten)
                    zekerheid = round(random.uniform(min_zekerheid, max_zekerheid), 2)
                    log_entry = {
                        "timestamp": observation_time.isoformat(),
                        "robot_id": robot_id,
                        "run_id": run_id,
                        "modus": modus,
                        "ruimte": ruimte,
                        "object": object_detected,
                        "zekerheid": zekerheid
                    }
                    robot_logs.append(log_entry)
                logs_by_robot[robot_id] = robot_logs
            else:
                # Add a threat run
                # Use now minus random delta as start
                threat_start = now - timedelta(seconds=random.randint(0,25))
                robot_logs = self._generate_threat_run(robot_id, run_id, threat_start)
                logs_by_robot[robot_id] = robot_logs

        os.makedirs(self.rl_path, exist_ok=True)
        total_logs = 0

        for robot_id, logs in logs_by_robot.items():
            csv_path = self._get_csv_path(today, robot_id)
            file_exists = os.path.exists(csv_path)
            with open(csv_path, "a", newline="", encoding="utf-8") as csvfile:
                writer = csv.DictWriter(csvfile, fieldnames=columns)
                if not file_exists:
                    writer.writeheader()
                writer.writerows(logs)
            total_logs += len(logs)

        print(f"Generated {total_logs} {'(incl. threats)' if include_threat_run else ''} new log entries for the past 30 seconds in {len(logs_by_robot)} files")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate fake robot logs including threat runs for robotregels demo’s")
    parser.add_argument('--fill', choices=['y', 'n'], default='n', help="Fill old logs (y/n, default: n)")
    parser.add_argument('--nothreat', action='store_true', help="Disable threat runs (in create_new_logs)")
    args = parser.parse_args()
    fill_old_logs = args.fill.lower() == 'y'
    fl = FakeLogs(
        robot_logs_path="/var/log/robomaidsecurity/robots"
    )
    if fill_old_logs:
        fl.create_robots()
        fl.fill_old_logs(start_from=(datetime.now()-timedelta(days=1)))
    fl.create_new_logs(include_threat_run=not args.nothreat)