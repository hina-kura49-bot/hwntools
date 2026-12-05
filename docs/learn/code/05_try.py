from hwntools import firmware

report = firmware.analyze("flash.bin", "analysis", backend="python")
for f in report.findings:
    if f.severity == "critical":
        print(f.rule_id, "|", f.title, "|", f.evidence)
