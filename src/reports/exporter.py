import csv
import html
import io


def alerts_to_csv(alerts):
    output = io.StringIO()
    fields = [
        "timestamp", "rule", "severity", "title",
        "username", "src_ip", "description", "status",
    ]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(alerts)
    return output.getvalue()


def alerts_to_html(alerts):
    rows = []
    columns = ["timestamp", "severity", "title", "username", "src_ip", "status"]
    for alert in alerts:
        cells = "".join(
            f"<td>{html.escape(str(alert.get(key, '')))}</td>"
            for key in columns
        )
        rows.append(f"<tr>{cells}</tr>")
    headings = "".join(f"<th>{html.escape(key)}</th>" for key in columns)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>SentinelSOC Report</title>
<style>body{{font-family:Arial;padding:24px}}table{{width:100%;border-collapse:collapse}}
th,td{{border:1px solid #ccc;padding:8px;text-align:left}}th{{background:#e8edf5}}</style>
</head><body><h1>SentinelSOC Incident Report</h1>
<table><tr>{headings}</tr>{''.join(rows)}</table></body></html>"""
