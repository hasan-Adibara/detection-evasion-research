# Telemetry-horizon mapper + coverage calculator (offline, stdlib only)
# SCOPE: LAB-ONLY / EDUCATIONAL. Read-only arithmetic on embedded fixtures
#        shaped like the artifacts a review starts from: event-log channel
#        settings, a Sysmon deployment-state export, and a test matrix.
#        No hosts touched, no agents probed, no payloads.
# WHAT IT PROVES:
#   1. The lookback window is arithmetic, not vibes: a busy DC's Security
#      channel at 20 MB holds minutes, not days, and the number decides
#      whether "hunt after the alert" can ever see the start of a story.
#   2. Agent health is a patchwork, not a circle: a deployment-state export
#      with a stopped Sysmon service on a third of hosts is the named hole
#      the sensor-horizon model predicts.
#   3. Coverage is a fraction with a denominator: 4 variants x 3 hosts per
#      technique turns "we detect evasion" into a measured percentage --
#      and the residue table shows what still leaks when the evasion wins.
# EXPECTED OUTPUT (verified by running this script):
#   LOOKBACK: Security.evtx 20 MB, 60 eps x 700 B avg
#     holds ~499 s -> lookback window ~8 min on the busy DC
#     an analyst hunting 12 min after the alert misses the start by construction
#   HORIZON MAP: 5 hosts x 4 sensors -> 6 holes
#     web01 sysmon:         : STOPPED (patch process rolled it back after reimage)
#     web01 ps-scriptblock: : OFF
#     web01 log-size:       : 20MB
#     dc01  sysmon:         : STOPPED
#     dc02  ps-scriptblock: : OFF
#     dc02  etw-forwarding: : OFF
#     estate-wide agent health: 14/20 sensor-host pairs alive (70%)
#   COVERAGE: 4 techniques, 4 variants x 3 hosts = 12 executions each
#     LOBin exec        : 12/12 detected (100%)  leaks: EID 3 destination
#     Scriptblock downg.:  3/12 detected ( 25%)  leaks: 4688 cmdline
#     ETW patch         :  9/12 detected ( 75%)  leaks: EID 8 thread
#     Timestomping      :  0/12 detected (  0%)  leaks: USN journal record
#   VERDICT: weakest links are the two holes with named owners -- fix the
#     rolling lookback and the stopped agents before buying new tooling.

SENSORS = ("sysmon", "ps-scriptblock", "etw-forwarding", "log-size")

# Fixture shaped like a deployment-state CSV from config management.
HOST_STATE = {
    "web01": {"sysmon": "STOPPED", "ps-scriptblock": "OFF",
              "etw-forwarding": "on", "log-size": "20MB"},
    "web02": {"sysmon": "running", "ps-scriptblock": "on",
              "etw-forwarding": "on", "log-size": "256MB"},
    "dc01":  {"sysmon": "STOPPED", "ps-scriptblock": "on",
              "etw-forwarding": "on", "log-size": "256MB"},
    "dc02":  {"sysmon": "running", "ps-scriptblock": "OFF",
              "etw-forwarding": "OFF", "log-size": "256MB"},
    "sql01": {"sysmon": "running", "ps-scriptblock": "on",
              "etw-forwarding": "on", "log-size": "256MB"},
}
NOTES = {
    ("web01", "sysmon"): "patch process rolled it back after reimage",
}

CHANNEL_MB = 20.0
EPS = 60                     # security events per second on the busy DC
REC_BYTES = 700


def lookback_seconds():
    return CHANNEL_MB * 1024 * 1024 / (EPS * REC_BYTES)


def coverage():
    # (technique, detected out of 12, what still leaks)
    return [
        ("LOBin exec        ", 12, "EID 3 destination"),
        ("Scriptblock downg.", 3, "4688 cmdline"),
        ("ETW patch         ", 9, "EID 8 thread"),
        ("Timestomping      ", 0, "USN journal record"),
    ]


def main():
    secs = lookback_seconds()
    print("LOOKBACK: Security.evtx %.0f MB, %d eps x %d B avg"
          % (CHANNEL_MB, EPS, REC_BYTES))
    print("  holds ~%.0f s -> lookback window ~%.0f min on the busy DC"
          % (secs, secs / 60))
    print("  an analyst hunting 12 min after the alert misses the start "
          "by construction")

    holes = []
    alive = 0
    total = 0
    for host, sensors in HOST_STATE.items():
        for sensor in SENSORS:
            total += 1
            state = sensors[sensor]
            if state in ("running", "on", "256MB"):
                alive += 1
            else:
                holes.append((host, sensor, state,
                              NOTES.get((host, sensor), "")))
    print("HORIZON MAP: %d hosts x %d sensors -> %d holes"
          % (len(HOST_STATE), len(SENSORS), len(holes)))
    for host, sensor, state, note in holes:
        print("  %-5s %-16s: %-7s (%s)" % (host, sensor + ":", state, note)
              if note else
              "  %-5s %-16s: %-7s" % (host, sensor + ":", state))
    print("  estate-wide agent health: %d/%d sensor-host pairs alive (%d%%)"
          % (alive, total, 100 * alive // total))

    print("COVERAGE: 4 techniques, 4 variants x 3 hosts = 12 executions each")
    for name, hit, leak in coverage():
        print("  %s: %2d/12 detected (%3d%%)  leaks: %s"
              % (name, hit, 100 * hit // 12, leak))
    print("VERDICT: weakest links are the two holes with named owners -- "
          "fix the")
    print("  rolling lookback and the stopped agents before buying new tooling.")


if __name__ == "__main__":
    main()
