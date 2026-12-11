BROWSER_HEADERS = {
    "Upgrade-Insecure-Requests": "1",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/159.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,"
        "application/signed-exchange;v=b3;q=0.7"
    ),
    "Sec-Ch-Ua": '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-User": "?1",
    "Sec-Fetch-Dest": "document",
    "Accept-Encoding": "gzip, deflate, br",
    "Accept-Language": "en-US,en;q=0.9",
    "Priority": "u=0, i",
}

REQUESTS_HEADERS = {
    **BROWSER_HEADERS,
    # requests/urllib3 only decodes Brotli when an optional Brotli package is
    # installed. Do not ask for br in requests mode or cached bodies can become
    # compressed mojibake instead of parseable HTML.
    "Accept-Encoding": "gzip, deflate",
}
