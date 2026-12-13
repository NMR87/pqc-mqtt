"""Reconstruct appendix tables from the de-identified event and calibration records."""
import csv
from collections import defaultdict
from decimal import Decimal
from math import exp, log, sqrt
from pathlib import Path
from statistics import correlation, mean, median, stdev

DATA = Path(__file__).resolve().parents[1] / "data" / "paired"
PROFILES = {"LAN":"LAN", "R10":"10/0", "R1":"1/0", "LOSS":"1/1"}
CHANGES = (("LAN", "LOSS"), ("R10", "R1"), ("R1", "LOSS"))
METRICS = ("setup_ms", "first_ms", "following_mean_ms")
TARGET = (1.0, 0.25, 0.25)
# Two-sided Student t, pointwise 95%; keys are candidate sample sizes, df = n-1.
T975 = {12:2.200985160, 16:2.131449546, 20:2.093024054, 24:2.068657610,
        28:2.051830516, 32:2.039513446}


def rows(filename):
    with (DATA / (filename + ".csv")).open(newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path, records, newline="\r\n"):
    with path.open("w",newline="") as file:
        writer = csv.DictWriter(file, list(records[0]), lineterminator=newline)
        writer.writeheader()
        writer.writerows(records)


def grouped(records, fields):
    groups = defaultdict(list)
    for record in records:
        groups[tuple(record[f] for f in fields)].append(record)
    return groups


def measurements():
    events = grouped(rows("events"), ["run"])
    runs = rows("runs")
    values = {}
    for r in runs:
        records = events.pop((r["run"],))
        if [int(e["message"]) for e in records] != list(range(12)):
            raise ValueError("Incomplete or unordered journal: " + r["run"])
        durations = []
        previous_end = 0
        for i, event in enumerate(records):
            start, end = int(event["start_ns"]), int(event["end_ns"])
            if start < previous_end or end <= start or event["status"] != "confirmed":
                raise ValueError("Invalid timestamp or unsuccessful event: " + r["run"])
            expected = ("publish","64",str(i),"16") if i else ("setup","32","","0")
            actual = tuple(event[k] for k in ("event","ack_header","ack_packet_id","reason"))
            if actual != expected or event["expected_packet_id"] != event["ack_packet_id"]:
                raise ValueError("Invalid acknowledgement: " + r["run"])
            durations.append(Decimal(end-start)/1_000_000)
            previous_end = end
        if (r["started"],r["failed"],r["eligible"]) != ("1","0","1"):
            raise ValueError("This release contains only started, successful, eligible calls")
        key = (r["series"], r["phase"], r["block"], r["profile"], r["path"])
        if key in values:
            raise ValueError("Duplicate cell: " + r["run"])
        values[key] = (durations[0], durations[1], mean(durations[2:]))
    if events:
        raise ValueError("Unmatched journal")
    return runs, values


def electronic_tables(out, runs, values):
    for phase in ("pilot","main"):
        direct, transit = [], []
        for (series, p, block), group in grouped(runs, ["series","phase","block"]).items():
            if p != phase:
                continue
            order = sorted(group,key=lambda r:int(r["position"]))
            if series == "D02":
                entry = dict(index=int(block[1:]),block=block,start_utc=order[0]["began"],
                             order="-".join(r["path"] for r in order))
                for path in ("S2", "S3", "S4", "S5"):
                    times = values[series,p,block,"LAN",path]
                    for suffix, x in zip(("Setup","First","Following"), times):
                        entry[path+suffix] = format(x.normalize(),"f")
                direct.append(entry)
            else:
                for r in order:
                    entry = {k:r[k] for k in ("phase","block","position","profile","path","run")}
                    entry.update(window=r["opens"],started=bool(int(r["started"])),pubacks=11,issues="")
                    times = values[series,p,block,r["profile"],r["path"]]
                    entry.update(zip(METRICS,map(str,times)))
                    transit.append(entry)
        prefix = "" if phase == "main" else "pilot_"
        write_csv(out / (prefix+"d02_block_values.csv"), direct, newline="\n")
        write_csv(out / (prefix+"d03_block_values.csv"), transit)


def interval(sample):
    n = len(sample)
    point = mean(sample)
    halfwidth = T975[n]*stdev(sample)/sqrt(n)
    return point, point-halfwidth, point+halfwidth, halfwidth


def contrasts(values, series, phase):
    blocks = sorted({block for s,p,block,_,_ in values if (s,p)==(series,phase)})
    expected = [(("P" if phase=="pilot" else "H")+f"{i:02}") for i in range(1,9 if phase=="pilot" else 33)]
    if blocks != expected:
        raise ValueError("Invalid block set")
    if series == "D02":
        for proxy in ("S4","S5"):
            for ref in ("S2","S3"):
                for m in range(3):
                    paired = [(values[series,phase,b,"LAN",proxy][m],
                               values[series,phase,b,"LAN",ref][m]) for b in blocks]
                    yield (proxy,ref,m), [float(a-b) for a,b in paired], [log(a/b) for a,b in paired]
    else:
        for base,new in CHANGES:
            for m in range(3):
                for ref in ("S2","S3"):
                    differences = []
                    for b in blocks:
                        def overhead(profile):
                            return values[series,phase,b,profile,"S5"][m] - values[series,phase,b,profile,ref][m]
                        differences.append(float(overhead(new)-overhead(base)))
                    yield (base,new,m,ref), differences, []


def planning(out,values):
    result = []
    for series in ("D02","D03"):
        forecast = []
        for key,diffs,_ in contrasts(values,series,"pilot"):
            if series=="D03" and key[:2] != CHANGES[0]:
                continue
            for n,critical in T975.items():
                m = key[2]
                hw = critical*stdev(diffs)/sqrt(n)
                forecast.append(dict(series=series,candidate_n=n,contrast="/".join(map(str,key)),
                                     metric=METRICS[m],pilot_pairs=len(diffs),halfwidth_ms=hw,
                                     target_ms=TARGET[m],met=hw<=TARGET[m]))
        acceptable = [n for n in T975 if all(r["met"] for r in forecast if r["candidate_n"]==n)]
        for r in forecast:
            r["selected_n"] = min(acceptable) if acceptable else max(T975)
        result.extend(forecast)
    write_csv(out/"pilot_planning.csv",result)


def paired_table(values):
    lines, diagnostic = [], {}
    for (proxy,ref,m),differences,logs in contrasts(values,"D02","main"):
        est,low,high,hw = interval(differences)
        ratio,lo,hi = map(exp,interval(logs)[:3])
        label = ("Setup","First","Mean 2–11")[m]
        lines.append(f"{proxy}/{ref} {label} {len(differences)} {est:.3f} [{low:.3f}, {high:.3f}] "
                     f"{ratio:.3f} [{lo:.3f}, {hi:.3f}] {hw:.3f} {'met' if hw<=TARGET[m] else 'missed'}")
        if (proxy,ref,m)==("S5","S3",0):
            diagnostic["setup_lag1_r"] = correlation(differences[:-1],differences[1:])
            diagnostic["setup_block_r"] = correlation(range(1,33),differences)
        if (proxy,ref,m)==("S4","S3",1):
            diagnostic["H22_difference_ms"] = differences[21]
    return lines, diagnostic


def calibrated_conditions():
    echo = grouped(rows("calibration_echo"),["profile","crossing"])
    packets = grouped(rows("calibration_received"),["profile","crossing","direction","kind"])
    trains = rows("calibration_trains")
    stats = {}
    for train in trains:
        key = tuple(train[k] for k in ("profile","crossing","direction","kind"))
        obs = packets.pop(key)
        sent, size = int(train["sent"]), int(train["ip_bytes"])
        received = [int(r["seq"]) for r in obs]
        if len(set(received))!=len(received) or not set(received)<=set(range(sent)):
            raise ValueError("Duplicate or unexpected probe")
        if train["kind"] == "loss":
            stat = 100*(sent-len(received))/sent
        else:
            elapsed = (int(obs[-1]["arrival_ns"])-int(obs[0]["arrival_ns"]))/1e9
            stat = (len(received)-1)*size*8/elapsed/1e6
        stats[key] = stat
    if packets:
        raise ValueError("Unmatched probe records")
    lines = []
    for p,name in PROFILES.items():
        for crossing in ("Direct","Outer nginx"):
            rtt = median(float(r["ms"]) for r in echo[p,crossing])
            fields = [f"{name} {crossing}" if crossing=="Direct" else crossing, f"{rtt:.2f}"]
            for kind in ("rate","loss"):
                fields.append(" / ".join(f"{stats[p,crossing,d,kind]:.2f}" for d in ("F","R")))
            lines.append(" ".join(fields))
    return lines


def transit_table(values,runs):
    stats, widths = {}, []
    for (base,new,m,ref),diffs,_ in contrasts(values,"D03","main"):
        point,low,high,hw = interval(diffs)
        stats[base,new,m,ref] = (f"{point:.2f} [{low:.2f}, {high:.2f}]",len(diffs))
        if (base,new)==CHANGES[0]:
            widths.append(dict(reference=ref,metric=METRICS[m],halfwidth_ms=hw,
                               target_ms=TARGET[m],met=hw<=TARGET[m]))
    lines = calibrated_conditions()
    for base,new in CHANGES:
        for m,label in enumerate(("CONNACK","PUBACK 1","PUBACK 2–11")):
            s2,n2 = stats[base,new,m,"S2"]
            s3,n3 = stats[base,new,m,"S3"]
            change = f"{PROFILES[base]} → {PROFILES[new]} " if m==0 else ""
            lines.append(f"{change}{label} {s2} {s3} {n2} / {n3}")
    groups = grouped([r for r in runs if (r["series"],r["phase"])==("D03","main")],["profile","path"])
    for p,name in PROFILES.items():
        row = [name]
        for s in ("S2","S3","S5"):
            cells = groups[p,s]
            started = sum(int(c["started"]) for c in cells)
            failed = sum(int(c["failed"]) for c in cells)
            unverified = sum(c["started"]=="1" and c["failed"]=="0" and c["eligible"]=="0" for c in cells)
            row.append(f"{failed}/{started} ({unverified})")
        lines.append(" ".join(row))
    return lines,widths


def analyse(out):
    out.mkdir(parents=True, exist_ok=True)
    runs, values = measurements()
    electronic_tables(out, runs, values)
    planning(out, values)
    a6, diagnostic = paired_table(values)
    a7, widths = transit_table(values, runs)
    for name, lines in [("table_A6", a6), ("table_A7", a7)]:
        (out / (name + ".txt")).write_text("\n".join(lines) + "\n", encoding="utf-8")
    write_csv(out / "d02_diagnostics.csv", [diagnostic])
    write_csv(out / "d03_primary_precision.csv", widths)
