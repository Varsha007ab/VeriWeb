import logging

logger = logging.getLogger(__name__)
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, HttpUrl
from fastapi.middleware.cors import CORSMiddleware

from scanner import scan_website, calculate_overall_trust
from url_security import validate_public_url, UnsafeURLError
from database import init_db, save_scan, get_scan_history

app = FastAPI(
    title="VeriWeb API",
    description="Website privacy and trust risk analyzer",
    version="1.0.0"
)
init_db()

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


class ScanRequest(BaseModel):
    url: HttpUrl


@app.get("/")
def home():
    return {
        "message": "Welcome to VeriWeb API",
        "status": "running"
    }


@app.post("/scan")
def scan_url(request: ScanRequest):

    url = str(request.url)

    try:
        url = validate_public_url(url)

    except UnsafeURLError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc

    try:

        result = scan_website(url)

        trust = calculate_overall_trust(result)

        scan_data = {

            # Basic website information

            "url": url,
            "title": result.get("title"),
            "https": result.get("https"),
            "status_code": result.get("status_code"),

            # Scan information

            "scan_status": result.get("scan_status"),
            "scan_message": result.get("scan_message"),

            # Domain information

            "domain_age": result.get("domain_age"),

            # Trust scores

            "fraud_risk_score": trust.get("fraud_risk_score"),
            "privacy_risk_score": trust.get("privacy_risk_score"),
            "transparency_score": trust.get("privacy_transparency_score"),
            "overall_trust_score": trust.get("overall_trust_score"),
            "overall_trust_level": trust.get("overall_trust_level"),

            # Assessment explanations

            "assessment_reasons": trust.get("overall_trust_reasons", []),

# Assessment coverage
"assessment_coverage": trust.get("assessment_coverage"),
"missing_assessments": trust.get("missing_assessments", []),

# Detailed explanations
"fraud_risk_reasons": trust.get("fraud_risk_reasons", []),
"privacy_risk_reasons": trust.get("privacy_risk_reasons", []),
"transparency_reasons": trust.get("transparency_reasons", []),

            # Cookie analysis

            "cookies": result.get("cookies", []),
            "cookie_categories": result.get("cookie_categories", {}),

            # Third-party analysis

            "third_party_domains": result.get("third_party_domains", []),
            "third_party_categories": result.get("third_party_categories", {}),

            # Privacy policy analysis

            "privacy_policy_url": result.get("privacy_policy_url"),
            "privacy_policy_analysis": result.get("privacy_policy_analysis"),

            # Business policy analysis

            "business_policies": result.get("business_policies", {}),

            # Website structure

            "links": result.get("links"),
            "images": result.get("images"),
            "scripts": result.get("scripts"),
            "forms": result.get("forms"),
                        "iframes": result.get("iframes")

        }

        scan_data["scan_id"] = save_scan(scan_data)

        return scan_data

    except Exception:
      logger.exception("Website scan failed")

    raise HTTPException(
        status_code=500,
        detail="The website scan could not be completed."
    )

@app.get("/history")
def history(limit: int = 20):

    scans = get_scan_history(limit)

    return {
        "total": len(scans),
        "scans": scans
    }