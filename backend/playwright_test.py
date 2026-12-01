from playwright.sync_api import sync_playwright

url = "https://www.ebay.com"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)

    page = browser.new_page(
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/154.0.0.0 Safari/537.36"
    )

    try:
        response = page.goto(
            url,
            wait_until="domcontentloaded",
            timeout=30000
        )

        print("URL:", page.url)
        print("Status:", response.status if response else "No response")
        print("Title:", page.title())

        print("Cookies:", len(page.context.cookies()))
        print("Links:", len(page.locator("a").all()))
        print("Scripts:", len(page.locator("script").all()))
        print("Forms:", len(page.locator("form").all()))

    except Exception as e:
        print("Error:", e)

    finally:
        browser.close()
