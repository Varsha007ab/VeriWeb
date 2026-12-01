import html

import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin
from playwright.sync_api import sync_playwright
import tldextract
import whois
from url_security import validate_public_url, UnsafeURLError

# ============================================================
# ROOT DOMAIN
# ============================================================

def get_root_domain(url):
    extracted = tldextract.extract(url)

    if not extracted.domain or not extracted.suffix:
        return ""

    return f"{extracted.domain}.{extracted.suffix}"

def get_domain_information(url):
    
    parsed = urlparse(url)

    hostname = parsed.netloc.lower()

    if hostname.startswith("www."):
        hostname = hostname[4:]

    root_domain = get_root_domain(url)

    return {
        "hostname": hostname,
        "root_domain": root_domain
    }

def get_domain_age(url):
    
    from datetime import datetime, timezone

    root_domain = get_root_domain(url)

    if not root_domain:
        return {
            "domain_created": None,
            "domain_age_days": None,
            "domain_age_years": None
        }

    try:
        domain_info = whois.whois(root_domain)
        creation_date = domain_info.get("creation_date")

        if isinstance(creation_date, list):
            creation_date = next(
                (date for date in creation_date if date),
                None
            )

        if not creation_date:
            raise ValueError("Creation date unavailable")

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(
                tzinfo=timezone.utc
            )

        age = datetime.now(timezone.utc) - creation_date

        if age.days < 0:
            raise ValueError("Invalid creation date")

        return {
            "domain_created": creation_date.strftime("%Y-%m-%d"),
            "domain_age_days": age.days,
            "domain_age_years": round(age.days / 365.25, 2)
        }

    except Exception:
        return {
            "domain_created": None,
            "domain_age_days": None,
            "domain_age_years": None
        }
        

def detect_challenge_page(html, title=""):
    """Detect common signs of an automated-access challenge."""
    content = (html or "").lower()
    page_title = (title or "").lower()
    combined = content + " " + page_title

    signals = [
        "challenge-container",
        "awswafintegration",
        "captcha",
        "verify you are human",
        "checking your browser",
        "automated access"
    ]

    detected = [signal for signal in signals if signal in combined]

    return {
        "is_challenge": bool(detected),
        "challenge_signals": detected,
        "message": (
            "The website presented an automated-access challenge."
            if detected
            else "No common automated-access challenge indicators detected."
        )
    }

def detect_ecommerce_site(scan_result):
    """Estimate whether a successfully scanned page is an online store."""

    if scan_result.get("scan_status") != "success":
        return {
            "is_ecommerce": None,
            "shopping_indicators": [],
            "detection_status": "unavailable",
            "message": "E-commerce detection requires a complete website scan."
        }

    title = (scan_result.get("title") or "").lower()
    url = (scan_result.get("url") or "").lower()
    page_text = (scan_result.get("page_text_excerpt") or "").lower()

    # Generic terms are useful evidence, but not enough on their own.
    generic_keywords = [
        "shop", "store", "cart", "checkout", "product",
        "shopping", "add to cart", "buy now", "price",
        "shipping", "returns"
    ]

    matches = [
        keyword for keyword in generic_keywords
        if keyword in f"{title} {url} {page_text}"
    ]

    # Require stronger evidence of actual shopping functionality.
    strong_phrases = [
        "add to cart",
        "buy now",
        "proceed to checkout",
        "shopping cart",
        "view cart"
    ]

    strong_matches = [
        phrase for phrase in strong_phrases
        if phrase in page_text
    ]

    # A generic title or article mentioning shopping is not sufficient.
    is_ecommerce = bool(strong_matches)

    return {
        "is_ecommerce": is_ecommerce,
        "shopping_indicators": matches,
        "detection_status": "heuristic",
        "message": (
            "Classification is based on shopping-related page text; "
            "verify the evidence before drawing conclusions."
        )
    }





def calculate_fraud_risk(scan_result):

    score = 0
    reasons = []
    limitations = []

    if scan_result.get("scan_status") != "success":
        return {
            "fraud_risk_score": None,
            "fraud_risk_level": "Not Available",
            "fraud_risk_reasons": [
                "The website scan was incomplete."
            ]
        }

    # Domain age
    age_days = (
        scan_result.get("domain_age") or {}
    ).get("domain_age_days")

    if age_days is None:
        limitations.append("Domain age could not be verified.")

    elif age_days < 30:
        score += 25
        reasons.append("Domain is less than 30 days old.")

    elif age_days < 180:
        score += 15
        reasons.append("Domain is less than 6 months old.")

    elif age_days < 365:
        score += 8
        reasons.append("Domain is less than 1 year old.")

    else:
        reasons.append("Domain is at least 1 year old.")

    # HTTPS
    https = scan_result.get("https")

    if https is False:
        reasons.append("Website does not use HTTPS.")

    elif https is True:
        reasons.append("HTTPS connection detected.")

    else:
        limitations.append("HTTPS status is unavailable.")

    # E-commerce checks
    ecommerce = detect_ecommerce_site(scan_result)

    if ecommerce.get("is_ecommerce") is True:

        policies = scan_result.get("business_policies") or {}

        checks = {
            "contact": "Contact information",
            "return_refund": "Return/refund policy",
            "shipping": "Shipping policy",
            "terms": "Terms and conditions"
        }

        for key, label in checks.items():
            if not policies.get(key):
                limitations.append(
                    f"{label} link was not detected."
                )

    else:
        reasons.append(
            "Shopping-specific checks were not applied."
        )

    score = min(score, 100)

    # Avoid misleading scores when evidence is missing
    if age_days is None or https is None:
        score = None
        level = "Not Available"

    elif score < 20:
        level = "Low"

    elif score < 50:
        level = "Medium"

    elif score < 75:
        level = "High"

    else:
        level = "Very High"

    reasons.extend(limitations)

    reasons.append(
        "This assessment is based on limited website "
        "signals and does not establish whether a "
        "website is fraudulent or legitimate."
    )

    return {
        "fraud_risk_score": score,
        "fraud_risk_level": level,
        "fraud_risk_reasons": reasons
    }


# ============================================================
# THIRD-PARTY CLASSIFICATION
# ============================================================


def classify_third_party(domain):

    hostname = urlparse("//" + domain).hostname

    if not hostname:
        return "unknown"

    hostname = hostname.lower().rstrip(".")

    services = {
        "analytics": [
            "google-analytics.com",
            "googletagmanager.com",
            "analytics.google.com",
            "hotjar.com",
            "clarity.ms",
            "mixpanel.com",
            "matomo.cloud"
        ],

        "advertising": [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "facebook.net",
            "adnxs.com",
            "criteo.com"
        ],

        "social_media": [
            "facebook.com",
            "instagram.com",
            "twitter.com",
            "x.com",
            "linkedin.com"
        ],

        "payment": [
            "stripe.com",
            "paypal.com",
            "razorpay.com",
            "paytm.com"
        ],

        "cdn": [
            "cloudflare.com",
            "jsdelivr.net",
            "unpkg.com",
            "cloudfront.net",
            "akamai.net"
        ],

        "security": [
            "recaptcha.net",
            "hcaptcha.com"
        ]
    }

    for category, domains in services.items():

        for service in domains:

            if (
                hostname == service
                or hostname.endswith("." + service)
            ):
                return category

    return "unknown"



# ============================================================
# COOKIE CLASSIFICATION
# ============================================================


def classify_cookie(cookie_name):

    name = cookie_name.strip().lower()

    # Analytics cookies
    analytics_exact = {
        "_ga", "_gid", "_gat", "_clck", "_clsk"
    }

    analytics_prefixes = (
        "_ga_", "_gat_", "_pk_id.", "_pk_ses.", "_hj"
    )

    # Advertising cookies
    advertising_exact = {
        "_fbp", "_fbc", "_gcl_au", "ide", "test_cookie"
    }

    advertising_prefixes = (
        "_gcl_", "_uet"
    )

    # Session cookies
    session_exact = {
        "session", "sessionid", "session_id",
        "phpsessid", "jsessionid", "connect.sid",
        "asp.net_sessionid"
    }

    # Cookie consent preferences
    consent_exact = {
        "cookieconsent", "cookie_consent",
        "optanonconsent", "optanonalertboxclosed",
        "cookie_notice_accepted"
    }

    if name in analytics_exact or name.startswith(analytics_prefixes):
        return "analytics"

    if name in advertising_exact or name.startswith(advertising_prefixes):
        return "advertising"

    if name in session_exact:
        return "session"

    if name in consent_exact:
        return "consent"

    return "unknown"



# ============================================================
# PRIVACY TRANSPARENCY SCORE
# ============================================================


def calculate_transparency_score(scan_result):

    if scan_result.get("scan_status") != "success":
        return {
            "privacy_transparency_score": None,
            "transparency_reasons": [
                "Website scan was blocked or incomplete."
            ]
        }

    policy = scan_result.get("privacy_policy_analysis")

    if not policy or not policy.get("policy_found"):
        return {
            "privacy_transparency_score": None,
            "transparency_reasons": [
                "A privacy policy could not be located or analyzed.",
                "Insufficient evidence to assess transparency."
            ]
        }

    if not policy.get("policy_text_length"):
        return {
            "privacy_transparency_score": None,
            "transparency_reasons": [
                "Privacy policy content is unavailable."
            ]
        }

    score = 20
    reasons = ["Privacy policy content retrieved."]

    findings = policy.get("policy_findings") or []

    checks = {
        "data_collection": (15, "Data collection"),
        "data_sharing": (15, "Data sharing"),
        "tracking": (10, "Tracking technologies"),
        "data_retention": (15, "Data retention"),
        "user_rights": (15, "User privacy rights"),
        "cookies": (10, "Cookie usage")
    }

    for key, (points, label) in checks.items():

        if key in findings:
            score += points
            reasons.append(
                f"{label}: related keywords detected."
            )
        else:
            reasons.append(
                f"{label}: not detected in the analyzed text."
            )

    reasons.append(
        "Keyword detection does not guarantee "
        "privacy compliance or policy accuracy."
    )

    return {
        "privacy_transparency_score": min(score, 100),
        "transparency_reasons": reasons
    }


# ============================================================
# PRIVACY RISK SCORE
# ============================================================


def calculate_privacy_risk(scan_result):

    score = 0
    reasons = []

    if scan_result.get("scan_status") != "success":
        return {
            "privacy_risk_score": None,
            "privacy_risk_level": "Not Available",
            "privacy_risk_reasons": [
                "Website scan was blocked or incomplete."
            ]
        }

    https = scan_result.get("https")
    cookies = scan_result.get("cookie_categories")
    domains = scan_result.get("third_party_categories")

    # Check whether required information is available
    if https is None or cookies is None or domains is None:
        return {
            "privacy_risk_score": None,
            "privacy_risk_level": "Not Available",
            "privacy_risk_reasons": [
                "Insufficient information for privacy assessment."
            ]
        }

    # HTTPS assessment
    if https is False:
        score += 30
        reasons.append("Website does not use HTTPS.")
    else:
        reasons.append("HTTPS connection detected.")

    # Cookie analysis
    analytics_cookies = sum(
        1 for category in cookies.values()
        if category == "analytics"
    )

    advertising_cookies = sum(
        1 for category in cookies.values()
        if category == "advertising"
    )

    unknown_cookies = sum(
        1 for category in cookies.values()
        if category == "unknown"
    )

    if analytics_cookies:
        score += min(analytics_cookies * 5, 15)
        reasons.append(
            f"{analytics_cookies} analytics cookie(s) detected."
        )

    if advertising_cookies:
        score += min(advertising_cookies * 10, 25)
        reasons.append(
            f"{advertising_cookies} advertising cookie(s) detected."
        )

    if unknown_cookies:
        reasons.append(
            f"{unknown_cookies} cookie(s) could not be classified. "
            "Their privacy impact is unknown."
        )

    # Third-party analysis
    analytics_services = sum(
        1 for category in domains.values()
        if category == "analytics"
    )

    advertising_services = sum(
        1 for category in domains.values()
        if category == "advertising"
    )

    if analytics_services:
        score += min(analytics_services * 5, 10)
        reasons.append(
            f"{analytics_services} potential analytics service(s) detected."
        )

    if advertising_services:
        score += min(advertising_services * 10, 20)
        reasons.append(
            f"{advertising_services} potential advertising service(s) detected."
        )

    score = min(score, 100)

    if score < 20:
        level = "Low"
    elif score < 50:
        level = "Medium"
    elif score < 75:
        level = "High"
    else:
        level = "Very High"

    if score == 0:
        reasons.append(
            "No scored privacy risk indicators were detected."
        )

    reasons.append(
        "This assessment is limited to observed website signals. "
        "Dynamic tracking and undisclosed data collection "
        "may not be detected."
    )

    return {
        "privacy_risk_score": score,
        "privacy_risk_level": level,
        "privacy_risk_reasons": reasons
    }


def calculate_overall_trust(scan_result):

    fraud = calculate_fraud_risk(scan_result)
    privacy = calculate_privacy_risk(scan_result)
    transparency = calculate_transparency_score(scan_result)

    fraud_score = fraud.get("fraud_risk_score")
    privacy_score = privacy.get("privacy_risk_score")
    transparency_score = transparency.get(
        "privacy_transparency_score"
    )

    reasons = []

    # Collect detailed assessment explanations
    reasons.extend(
        fraud.get("fraud_risk_reasons", [])
    )

    reasons.extend(
        privacy.get("privacy_risk_reasons", [])
    )

    reasons.extend(
        transparency.get("transparency_reasons", [])
    )

    # Check assessment availability
    scores = {
        "Fraud risk": fraud_score,
        "Privacy risk": privacy_score,
        "Transparency": transparency_score
    }

    missing = [
        name for name, value in scores.items()
        if value is None
    ]

    available_count = 3 - len(missing)

    coverage = round(
        available_count / 3 * 100
    )



    if (
        fraud_score is None
        or privacy_score is None
        or transparency_score is None
    ):
        trust_score = None
        level = "Not Available"
        reasons.append(
            "Overall trust could not be calculated because the following "
            "assessments are unavailable: " + ", ".join(missing)
        )
    else:
        trust_score = round(
            (100 - fraud_score) * 0.40
            + (100 - privacy_score) * 0.35
            + transparency_score * 0.25
        )
        if trust_score >= 80:
            level = "Higher"
        elif trust_score >= 60:
            level = "Moderate"
        else:
            level = "Lower"
        reasons.append(
            "Overall trust was calculated using weighted fraud, privacy "
            "and transparency assessments."
        )

    reasons.append(
        "This is an experimental assessment, "
        "not a guarantee of website safety."
    )

    return {
        "overall_trust_score": trust_score,
        "overall_trust_level": level,
        "overall_trust_reasons": reasons,

        "fraud_risk_score": fraud_score,
        "privacy_risk_score": privacy_score,
        "privacy_transparency_score": transparency_score,

        "assessment_coverage": coverage,
        "missing_assessments": missing,

        "fraud_risk_reasons": fraud.get(
            "fraud_risk_reasons", []
        ),

        "privacy_risk_reasons": privacy.get(
            "privacy_risk_reasons", []
        ),

        "transparency_reasons": transparency.get(
            "transparency_reasons", []
        )
    }


# ============================================================
# FIND PRIVACY POLICY
# ============================================================

def find_privacy_policy(url, soup):

    possible_names = [
        "privacy policy",
        "privacy",
        "privacy notice",
        "data privacy",
        "data protection"
    ]

    # Check links on current page
    for link in soup.find_all("a"):

        link_text = link.get_text(
            " ",
            strip=True
        ).lower()

        href = link.get("href")

        if not href:
            continue

        for name in possible_names:

            if name in link_text:

                policy_url = urljoin(url, href)

                try:
                    validate_public_url(policy_url)
                    return policy_url
                except UnsafeURLError:
                    continue

    # Try common privacy-policy URLs
    common_paths = [
        "/privacy-policy",
        "/privacy",
        "/privacy-policy/",
        "/privacy/"
    ]

    for path in common_paths:

        policy_url = urljoin(
            url,
            path
        )

        try:
            validate_public_url(policy_url)

            policy_response = requests.get(
                policy_url,
                timeout=5,
                allow_redirects=False,
                headers={
                    "User-Agent": "Mozilla/5.0"
                }
            )

            if policy_response.status_code == 200:

                return policy_url

        except (requests.RequestException, UnsafeURLError):

            continue

    return None


# ============================================================
# FIND BUSINESS POLICIES
# ============================================================

def find_business_policies(url, soup):

    policies = {
        "contact": None,
        "return_refund": None,
        "shipping": None,
        "terms": None
    }

    keywords = {

        "contact": [
            "contact",
            "contact us",
            "customer support"
        ],

        "return_refund": [
            "return",
            "refund",
            "returns & refunds",
            "return policy"
        ],

        "shipping": [
            "shipping",
            "delivery",
            "shipping policy"
        ],

        "terms": [
            "terms",
            "terms and conditions",
            "terms of service"
        ]
    }

    links = soup.find_all(
        "a",
        href=True
    )

    for link in links:

        text = link.get_text(
            " ",
            strip=True
        ).lower()

        href = link.get("href")

        if not href:
            continue

        full_url = urljoin(
            url,
            href
        ).lower()

        for category, words in keywords.items():

            if policies[category] is None:

                for word in words:

                    if word in text or word in full_url:

                        policies[category] = urljoin(
                            url,
                            href
                        )

                        break

    return policies


# ============================================================
# ANALYZE PRIVACY POLICY
# ============================================================

def analyze_privacy_policy(policy_url):

    if not policy_url:

        return {
            "policy_found": False,
            "policy_text_length": 0,
            "policy_findings": []
        }

    try:
        validate_public_url(policy_url)

        response = requests.get(
            policy_url,
            timeout=10,
            allow_redirects=False,
            headers={
                "User-Agent": "Mozilla/5.0"
            }
        )

        if response.status_code != 200:

            return {
                "policy_found": False,
                "policy_text_length": 0,
                "policy_findings": []
            }

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        # Remove elements that do not contain useful text
        for element in soup(
            ["script", "style", "noscript"]
        ):

            element.decompose()

        policy_text = soup.get_text(
            " ",
            strip=True
        ).lower()

        findings = []

        privacy_keywords = {

            "data_collection": [
                "collect personal data",
                "collect personal information",
                "information we collect",
                "data we collect"
            ],

            "data_sharing": [
                "share your information",
                "share personal data",
                "third parties",
                "third-party"
            ],

            "advertising": [
                "advertising",
                "advertisements",
                "targeted advertising"
            ],

            "tracking": [
                "tracking",
                "track your activity",
                "tracking technologies"
            ],

            "data_retention": [
                "retain your information",
                "data retention",
                "retain personal data"
            ],

            "user_rights": [
                "your rights",
                "right to access",
                "right to delete",
                "right to erasure"
            ],

            "cookies": [
                "cookies",
                "cookie policy"
            ]
        }

        for category, keywords in privacy_keywords.items():

            for keyword in keywords:

                if keyword in policy_text:

                    findings.append(category)

                    break

        return {
            "policy_found": True,
            "policy_text_length": len(policy_text),
            "policy_findings": findings
        }

    except (requests.RequestException, UnsafeURLError):

        return {
            "policy_found": False,
            "policy_text_length": 0,
            "policy_findings": []
        }


# ============================================================
# PLAYWRIGHT SCANNER
# ============================================================

def scan_with_playwright(url):

    with sync_playwright() as p:

        browser = p.chromium.launch(
            headless=True
        )

        page = browser.new_page(
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/154.0.0.0 Safari/537.36"
            )
        )

        try:

            response = page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=30000
            )

            status_code = (
                response.status
                if response
                else None
            )

            # =================================================
            # BROWSER BLOCKED
            # =================================================

            if status_code in [403, 429]:

                return {
                    "url": page.url,
                    "title": page.title(),
                    "https": page.url.startswith(
                        "https://"
                    ),
                    "status_code": status_code,
                    "scan_status": "blocked"
                }

            # =================================================
            # OTHER HTTP ERROR
            # =================================================

            if status_code is None or status_code < 200 or status_code >= 300:

                return {
                    "url": page.url,
                    "title": page.title() or "No title",
                    "https": page.url.startswith("https://"),
                    "status_code": status_code,
                    "scan_status": "http_error",
                    "error": "The browser did not receive a successful HTTP response."
                }

            # A 2xx status alone does not prove that a usable webpage loaded.
            # Parse the page and validate its content below.

            # =================================================
            # GET BROWSER-GENERATED HTML
            # =================================================

            
            html = page.content()

            challenge_result = detect_challenge_page(
                html,
                page.title()
            )

            if challenge_result["is_challenge"]:
                return {
                    "url": page.url,
                    "title": page.title() or "No title",
                    "https": page.url.startswith("https://"),
                    "status_code": status_code,
                    "scan_status": "blocked",
                    "scan_message": challenge_result["message"],
                    "challenge_signals": challenge_result["challenge_signals"],
                    "error": "Automated-access challenge detected."
                }

            soup = BeautifulSoup(
                html,
                "html.parser"
            )


            page_text = soup.get_text(" ", strip=True)
            page_title = page.title().strip()
            page_is_incomplete = (
                not page_title
                and not soup.find_all("a", href=True)
            ) or not page_text

            if page_is_incomplete:
                return {
                    "url": page.url,
                    "title": page_title or "No title",
                    "https": page.url.startswith("https://"),
                    "status_code": status_code,
                    "scan_status": "incomplete",
                    "error": "The server returned a response, but usable page content could not be verified.",
                    "links": len(soup.find_all("a")),
                    "images": len(soup.find_all("img")),
                    "scripts": len(soup.find_all("script")),
                    "forms": len(soup.find_all("form")),
                    "iframes": len(soup.find_all("iframe"))
                }

            # =================================================
            # COOKIES
            # =================================================

            cookies = page.context.cookies()

            cookie_names = []

            cookie_categories = {}

            for cookie in cookies:

                cookie_name = cookie.get("name")

                if not isinstance(cookie_name, str):
                    continue

                cookie_names.append(
                    cookie_name
                )

                cookie_categories[
                    cookie_name
                ] = classify_cookie(
                    cookie_name
                )

            # =================================================
            # THIRD-PARTY DOMAINS
            # =================================================

            base_domain = get_root_domain(
                page.url
            )

            third_party_domains = set()

            for tag in soup.find_all(
                ["a", "script", "img", "iframe"]
            ):

                attribute = (
                    tag.get("href")
                    or tag.get("src")
                )

                if isinstance(attribute, str) and attribute:

                    absolute_url = urljoin(
                        page.url,
                        attribute
                    )

                    domain = urlparse(
                        absolute_url
                    ).netloc.lower()

                    domain_root = get_root_domain(
                        absolute_url
                    )

                    if (
                        domain_root
                        and domain_root != base_domain
                    ):

                        third_party_domains.add(
                            domain
                        )

            # =================================================
            # CLASSIFY THIRD-PARTY DOMAINS
            # =================================================

            third_party_categories = {}

            for domain in third_party_domains:

                third_party_categories[
                    domain
                ] = classify_third_party(
                    domain
                )

            # =================================================
            # PRIVACY POLICY
            # =================================================

            privacy_policy_url = find_privacy_policy(
                page.url,
                soup
            )

            privacy_policy_analysis = (
                analyze_privacy_policy(
                    privacy_policy_url
                )
            )

            # =================================================
            # BUSINESS POLICIES
            # =================================================

            business_policies = find_business_policies(
                page.url,
                soup
            )

            # =================================================
            # RETURN RESULTS
            # =================================================

            return {

                "url": page.url,

                "title": page.title(),

                "https": page.url.startswith(
                    "https://"
                ),

                "status_code": status_code,

                "scan_status": "success",

                "privacy_policy_url": (
                    privacy_policy_url
                ),

                "privacy_policy_analysis": (
                    privacy_policy_analysis
                ),

                "links": len(
                    soup.find_all("a")
                ),

                "images": len(
                    soup.find_all("img")
                ),

                "scripts": len(
                    soup.find_all("script")
                ),

                "forms": len(
                    soup.find_all("form")
                ),

                "iframes": len(
                    soup.find_all("iframe")
                ),

                "cookies": cookie_names,

                "cookie_categories": (
                    cookie_categories
                ),

                "third_party_domains": sorted(
                    third_party_domains
                ),

                "business_policies": (
                    business_policies
                ),

                "third_party_categories": (
                    third_party_categories
                )
            }

        except Exception as e:

            return {

                "url": url,

                "title": None,

                "https": url.startswith(
                    "https://"
                ),

                "status_code": None,

                "scan_status": "error",

                "error": str(e)
            }

        finally:

            browser.close()


# ============================================================
# MAIN WEBSITE SCANNER
# ============================================================

def scan_website(url):

    # Make sure URL has a protocol
    if not url.startswith(
        ("http://", "https://")
    ):

        url = "https://" + url

    try:
        validate_public_url(url)

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=False,
            headers={
                "User-Agent": "Mozilla/5.0"
          }
        )

        # ====================================================
        # DETERMINE SCAN STATUS
        # ====================================================
        
        # ====================================================
        # HANDLE HTTP REDIRECTS SAFELY
        # ====================================================

        if response.status_code in [301, 302, 303, 307, 308]:
            return {
                "url": url,
                "title": None,
                "https": url.startswith("https://"),
                "status_code": response.status_code,
                "scan_status": "incomplete",
                "scan_message": (
                    "The website returned a redirect. "
                    "Automatic redirect following is disabled "
                    "for security reasons."
                )
            }

        # ====================================================
        # EXISTING PLAYWRIGHT FALLBACK
        # ====================================================

        if response.status_code in [202, 403, 429]:
            return {
                "url": url,
                "title": None,
                "https": url.startswith("https://"),
                "status_code": response.status_code,
                "scan_status": (
                    "incomplete" if response.status_code == 202 else "blocked"
                ),
                "scan_message": (
                    "The website could not be fully analyzed. "
                    "Browser-based scanning is temporarily disabled."
                )
            }

        if response.status_code != 200:
            return {
                "url": response.url,
                "title": "No title",
                "https": response.url.startswith("https://"),
                "status_code": response.status_code,
                "scan_status": "http_error",
                "error": f"Website returned HTTP status {response.status_code}."
            }

        scan_status = "success"

        # ====================================================
        # COOKIE ANALYSIS
        # ====================================================

        cookies = response.cookies

        cookie_names = []

        cookie_categories = {}

        for cookie in cookies:

            cookie_names.append(
                cookie.name
            )

            cookie_categories[
                cookie.name
            ] = classify_cookie(
                cookie.name
            )

        # ====================================================
        # PARSE HTML
        # ====================================================

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        request_challenge = detect_challenge_page(
            response.text,
            soup.title.get_text(" ", strip=True) if soup.title else ""
        )
        if request_challenge["is_challenge"]:
            return {
                "url": response.url,
                "title": soup.title.get_text(" ", strip=True) if soup.title else "No title",
                "https": response.url.startswith("https://"),
                "status_code": response.status_code,
                "scan_status": "blocked",
                "scan_message": request_challenge["message"],
                "challenge_signals": request_challenge["challenge_signals"],
                "error": "Automated-access challenge detected."
            }

        page_text = soup.get_text(" ", strip=True)
        page_title_text = (
            soup.title.get_text(" ", strip=True)
            if soup.title else ""
        )
        page_is_incomplete = (
            not page_title_text
            and not soup.find_all("a", href=True)
        ) or not page_text
        if page_is_incomplete:
            scan_status = "incomplete"

        # ====================================================
        # FIND PRIVACY POLICY
        # ====================================================

        privacy_policy_url = find_privacy_policy(
            response.url,
            soup
        )

        privacy_policy_analysis = (
            analyze_privacy_policy(
                privacy_policy_url
            )
        )

        # ====================================================
        # FIND BUSINESS POLICIES
        # ====================================================

        business_policies = find_business_policies(
            response.url,
            soup
        )

        # ====================================================
        # GET WEBSITE ROOT DOMAIN
        # ====================================================

        base_domain = get_root_domain(
            response.url
        )
        domain_information = get_domain_information(
             response.url
        )

        domain_age_information = get_domain_age(
            response.url
     )
        # ====================================================
        # WEBSITE TITLE
        # ====================================================

        title = (

            soup.title.string.strip()

            if soup.title
            and soup.title.string

            else "No title"
        )

        # ====================================================
        # BASIC HTML ELEMENTS
        # ====================================================

        links = soup.find_all("a")

        images = soup.find_all("img")

        scripts = soup.find_all("script")

        forms = soup.find_all("form")

        iframes = soup.find_all("iframe")

        # ====================================================
        # FIND THIRD-PARTY RESOURCES
        # ====================================================

        third_party_domains = set()

        # ====================================================
        # CHECK LINKS
        # ====================================================

        for link in links:

            href = link.get("href")

            if isinstance(href, str) and href:

                absolute_url = urljoin(
                    response.url,
                    href
                )

                parsed = urlparse(
                    absolute_url
                )

                domain = parsed.netloc.lower()

                if domain:

                    domain_root = get_root_domain(
                        absolute_url
                    )

                    if (
                        domain_root
                        and domain_root != base_domain
                    ):

                        third_party_domains.add(
                            domain
                        )

        # ====================================================
        # CHECK SCRIPTS
        # ====================================================

        for script in scripts:

            src = script.get("src")

            if isinstance(src, str) and src:

                absolute_url = urljoin(
                    response.url,
                    src
                )

                parsed = urlparse(
                    absolute_url
                )

                domain = parsed.netloc.lower()

                if domain:

                    domain_root = get_root_domain(
                        absolute_url
                    )

                    if (
                        domain_root
                        and domain_root != base_domain
                    ):

                        third_party_domains.add(
                            domain
                        )

        # ====================================================
        # CHECK IMAGES
        # ====================================================

        for image in images:

            src = image.get("src")

            if isinstance(src, str) and src:

                absolute_url = urljoin(
                    response.url,
                    src
                )

                parsed = urlparse(
                    absolute_url
                )

                domain = parsed.netloc.lower()

                if domain:

                    domain_root = get_root_domain(
                        absolute_url
                    )

                    if (
                        domain_root
                        and domain_root != base_domain
                    ):

                        third_party_domains.add(
                            domain
                        )

        # ====================================================
        # CHECK IFRAMES
        # ====================================================

        for iframe in iframes:

            src = iframe.get("src")

            if isinstance(src, str) and src:

                absolute_url = urljoin(
                    response.url,
                    src
                )

                parsed = urlparse(
                    absolute_url
                )

                domain = parsed.netloc.lower()

                if domain:

                    domain_root = get_root_domain(
                        absolute_url
                    )

                    if (
                        domain_root
                        and domain_root != base_domain
                    ):

                        third_party_domains.add(
                            domain
                        )

        # ====================================================
        # CLASSIFY THIRD-PARTY DOMAINS
        # ====================================================

        third_party_categories = {}

        for domain in third_party_domains:

            third_party_categories[
                domain
            ] = classify_third_party(
                domain
            )

        # ====================================================
        # RETURN SCAN RESULTS
        # ====================================================

        return {

            "url": response.url,
            "domain_information": domain_information,
            "domain_age": domain_age_information,
            "title": title,
            "page_text_excerpt": page_text[:500],
            "https": response.url.startswith(
                "https://"
            ),

            "status_code": response.status_code,

            "scan_status": scan_status,

            "privacy_policy_url": (
                privacy_policy_url
            ),

            "privacy_policy_analysis": (
                privacy_policy_analysis
            ),

            "links": len(links),

            "images": len(images),

            "scripts": len(scripts),

            "forms": len(forms),

            "iframes": len(iframes),

            "cookies": cookie_names,

            "cookie_categories": (
                cookie_categories
            ),

            "third_party_domains": sorted(
                third_party_domains
            ),

            "business_policies": (
                business_policies
            ),

            "third_party_categories": (
                third_party_categories
            )
        }

    except (requests.RequestException, UnsafeURLError) as e:

        return {

            "error": str(e),

            "scan_status": "error"
        }


# ============================================================
# TEST THE SCANNER
# ============================================================

if __name__ == "__main__":

    website = input(
        "Enter website URL: "
    )

    result = scan_website(
        website
    )

    print(
        "\n--- VeriWeb Scan Result ---"
    )

    for key, value in result.items():

        print(
            f"{key}: {value}"
        )

    privacy_result = calculate_privacy_risk(
        result
    )

    transparency_result = (
        calculate_transparency_score(
            result
        )
    )
    fraud_result = calculate_fraud_risk(result)
    ecommerce_result = detect_ecommerce_site(result)

    print("\n--- Fraud Risk Assessment ---")
    for key, value in fraud_result.items():
        print(f"{key}: {value}")

    print("\n--- E-commerce Detection ---")
    for key, value in ecommerce_result.items():
        print(f"{key}: {value}")

    print(
        "\n--- Privacy Risk Assessment ---"
    )

    for key, value in privacy_result.items():

        print(
            f"{key}: {value}"
        )

    print(
        "\n--- Privacy Transparency Assessment ---"
    )

    for key, value in transparency_result.items():

        print(
            f"{key}: {value}"
        )
        