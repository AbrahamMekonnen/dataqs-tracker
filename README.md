# DataQs Tracker

Finds errors worth challenging in a trucking company's federal safety record.

Roadside inspections go on a carrier's public record for 24 months, where brokers and insurers can see them. Mistakes can be corrected through DataQs, the US government's review system, but finding the entries worth challenging takes hours. This tool reads the record and points them out.

## What it does

- **Audits a carrier.** Pulls its inspections and violations from the US Department of Transportation's open data.
- **Sorts every violation** by simple, readable rules: possible challenge, worth a review, duplicate to verify, or about to expire.
- **Suggests the evidence** that would support each challenge, such as a court record or a dated repair photo.
- **Creates a PDF report** to share with the carrier.
- **Tracks the work**, with contact status, notes, email and the cost of each case.

The rules flag entries to look at. They do not decide whether a challenge will succeed.

## Built with

Python, Flask, SQLite and ReportLab. Data from [data.transportation.gov](https://data.transportation.gov).

## Run it locally

You need Python 3.10 or newer.

```bash
git clone https://github.com/AbrahamMekonnen/dataqs-tracker.git
cd dataqs-tracker
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
APP_PIN=choose-a-pin python app.py                   # http://localhost:8765
```

On Windows PowerShell, run `$env:APP_PIN="choose-a-pin"; python app.py` instead. Without `APP_PIN`, the app creates a PIN and saves it in `secret.json`.

Email is optional. Set it up in `email_config.json`, which the app creates on its first start.

| File | |
|---|---|
| `audit.py` | Fetches a carrier's record and applies the rules |
| `app.py` | Web app, PDF reports and email |
| `seed_db.py` | Creates the database |

---

An independent project, not affiliated with the FMCSA or any government agency.
