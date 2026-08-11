from datetime import date

from flask import Flask, jsonify, make_response, render_template, request, send_file

import audit
import pdf_report

app = Flask(__name__)


def no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/")
def index():
    return no_store(make_response(render_template("index.html")))


@app.get("/api/audit")
def api_audit():
    app.logger.info("Audit requested from %s", request.remote_addr)
    return no_store(jsonify(audit.run_full_audit()))


@app.post("/api/report.pdf")
def report_pdf():
    data = request.get_json(force=True, silent=True) or audit.run_full_audit()
    buf = pdf_report.build(data)
    name = f"shieldcheck-report-{date.today().isoformat()}.pdf"
    return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name=name)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False, threaded=True)
