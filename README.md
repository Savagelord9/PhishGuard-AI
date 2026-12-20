# PhishGuard AI

An Android app that detects phishing links and QR codes in real time, before you tap them.

## The problem
Most phishing spreads through links sent on WhatsApp, Telegram, Facebook, Instagram and X. Many tools rely on blacklists and manual reports, so a brand-new scam link can go undetected for days. PhishGuard AI analyzes the link itself, right when you receive it.

## Features
- URL scanner and QR code scanner
- AI analysis of the link (Gemini)
- WHOIS lookup (domain age and ownership)
- SSL certificate check
- Risk score with a clear verdict
- Scan history
- PDF report of each scan
- Built-in security tips
- Sign up and login

## Tech stack
- Kotlin (Android)
- Gemini API
- WHOIS and SSL checks
- Cloud-integrated backend

## Screenshots
![Home](screenshots/home.png)
![Scan result](screenshots/result.png)

## Getting started
1. Clone the repo: `git clone https://github.com/Savagelord9/PhishGuard-AI.git`
2. Open it in Android Studio
3. Add your Gemini API key in `local.properties`: `GEMINI_API_KEY=your_key_here`
4. Run the app on a device or emulator

## Status
Early stage, maintained by one developer. Built as a final year project at Foundation Polytechnic, Nigeria, and now being developed as an open-source tool.

## Roadmap
- Background scanning of links copied or shared to the app
- Fewer false positives in the detection engine
- Unit tests and documentation
- Detection of scam patterns common in Nigeria

## Contributing
Issues and pull requests are welcome. See CONTRIBUTING.md.

## License
MIT
