
# VeriWeb â€” Website Privacy & Trust Analyzer

VeriWeb is a full-stack website analysis application that evaluates
website privacy, transparency, domain information and potential fraud
risk indicators through an explainable, rule-based assessment system.

The project aims to help users understand website risk signals and
make more informed online decisions.

## Application Screenshots

### Homepage
![VeriWeb Homepage](frontend/screenshots/homepage.png)

### Analysis Dashboard
![Analysis Dashboard](frontend/screenshots/dashboard.png)

### Scan History
![Scan History](frontend/screenshots/history.png)


## Features

- Website URL analysis
- Domain registration age detection
- HTTPS verification
- Preliminary fraud risk assessment
- Privacy risk assessment
- Privacy policy analysis
- Cookie classification
- Third-party domain classification
- Business policy detection
- Weighted overall trust scoring
- Assessment coverage measurement
- Detailed assessment explanations
- Persistent scan history using SQLite
- PDF report export through browser printing
- Responsive dashboard
- Preliminary URL security validation

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, FastAPI |
| Database | SQLite |
| Web Analysis | Requests, BeautifulSoup |
| Browser Automation | Playwright |
| Domain Analysis | WHOIS, tldextract |
| Testing | unittest, FastAPI TestClient |
| Version Control | Git, GitHub |

## System Architecture

```mermaid
flowchart TD
    A[Frontend Dashboard] --> B[FastAPI]
    B --> C[URL Validation]
    C --> D[Website Scanner]
    D --> E[Fraud Risk Analysis]
    D --> F[Privacy Risk Analysis]
    D --> G[Transparency Analysis]
    E --> H[Trust Scoring Engine]
    F --> H
    G --> H
    H --> B
    B --> I[(SQLite Database)]
    I --> B
    B --> A
```

## Trust Scoring Methodology

The overall trust score combines three assessments:

- Fraud risk contribution: 40%
- Privacy risk contribution: 35%
- Privacy transparency: 25%

Formula:

Trust Score = 0.40 Ã— (100 âˆ’ Fraud Risk)
            + 0.35 Ã— (100 âˆ’ Privacy Risk)
            + 0.25 Ã— Transparency

An overall trust score is withheld when any required
assessment is unavailable.

Assessment coverage indicates the percentage of scoring
components available. It does not measure website safety
or assessment accuracy.

## Project Structure

```text
VeriWeb/
â”œâ”€â”€ backend/
â”‚   â”œâ”€â”€ api.py
â”‚   â”œâ”€â”€ scanner.py
â”‚   â”œâ”€â”€ database.py
â”‚   â”œâ”€â”€ url_security.py
â”‚   â”œâ”€â”€ test_scoring.py
â”‚   â”œâ”€â”€ test_url_security.py
â”‚   â”œâ”€â”€ test_database.py
â”‚   â”œâ”€â”€ test_api.py
â”‚   â””â”€â”€ requirements.txt
â”œâ”€â”€ frontend/
â”‚   â””â”€â”€ index.html
â”œâ”€â”€ .gitignore
â””â”€â”€ README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/varsha007ab/VeriWeb.git
cd VeriWeb
```

### 2. Set up the backend

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 3. Start the backend

```bash
python -m uvicorn api:app --host 127.0.0.1 --port 8000
```

API documentation:

http://127.0.0.1:8000/docs

### 4. Start the frontend

Open a separate terminal from the project root.

```bash
cd frontend
python -m http.server 5500 --bind 127.0.0.1
```

Open:

http://127.0.0.1:5500/index.html

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | / | API status |
| POST | /scan | Analyze a website |
| GET | /history | Retrieve recent scan summaries |

## Automated Testing

VeriWeb includes 25 passing automated tests covering:

- Risk and trust scoring
- Cookie and domain classification
- URL validation
- Database storage and retrieval
- API integration

Run the test suite from the backend directory:

```bash
python -m unittest test_scoring test_url_security test_database test_api -v
```

## Security and Privacy

- Preliminary validation of public HTTP/HTTPS destinations
- Rejection of private and loopback addresses
- Automatic HTTP redirects disabled
- Parameterized SQL queries
- Local scan history storage
- URL paths and query parameters excluded from stored URLs

## Known Limitations

- Risk assessments are heuristic and experimental.
- A high trust score does not guarantee website legitimacy.
- VeriWeb cannot verify whether a website is safe for payments.
- Some websites restrict automated access.
- Dynamic tracking may not be detected.
- Automatic Playwright fallback is temporarily disabled.
- Connection-time network security and DNS rebinding
  protections require further development.
- The application is intended for local educational use
  and is not ready for unrestricted public deployment.

## Future Enhancements

- Threat intelligence integration
- Advanced phishing and fraud detection
- Brand impersonation detection
- Secure browser-based scanning
- Improved tracker detection
- Real-world fraud detection evaluation
- Production deployment with network isolation

## Project Status

Functional local MVP developed as an educational
full-stack software engineering project.

