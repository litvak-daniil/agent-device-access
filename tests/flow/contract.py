"""The numbers and sentences of CONTRACT.md the flow tests check."""

EXEC_FAILED = 255  # "The CLI" 3: exec's exit for every failure but a usage error and the command's own code
ORDER_LIFE_S = 300  # "Payloads" 1: exp is issued_at + 300
RING_AFTER_S = 5.0  # "An order's life" 5: not taken 5 s after /order answered, the CLI rings and says so
ANSWER_GRACE_S = 30.0  # "An order's life" 7: a taken order's answer may come until exp + timeout_s + 30
EXEC_OUTPUT_LIMIT = 30720  # "Kinds of command" 4.2: exec keeps the last 30 KiB of its output
NOT_TAKEN_YET = "has not taken the order yet (last order taken "
NOT_TAKEN_IN_TIME = "did not take the order in time: it was away or busy with another order"
KIND_NOT_ALLOWED = "kind not allowed on this host"
INFO_FACTS = {
    "hostname",
    "os",
    "arch",
    "kernel",
    "uptime_s",
    "load1",
    "mem_total_mb",
    "mem_available_mb",
    "root_free_mb",
    "node_version",
}
