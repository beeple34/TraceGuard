[{"name": status, "info": str(sum([r["status"] == status for r in report["rows"]]))} for status in ["Review", "Match", "Unknown", "Frame", "Thread", "Region"]]
