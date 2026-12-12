# Link Checker — Scam Link Checker

**Free scam link checker for everyone, worldwide: check if a link is safe, spot a fake link, and understand clear English warnings — without ever opening the suspicious link.**

## Live Demo and APK

- **Live demo:** https://abdulhanan-ai.github.io/link-checker/
- **Android APK:** Download the latest APK from [GitHub Releases](https://github.com/abdulhanan-ai/link-checker/releases)

Link Checker helps people everywhere check suspicious message links before clicking. Its internal imitation dataset covers well-known banks, payment services, shops, social platforms, delivery firms, crypto services and tech companies from many countries, together with international domain endings and lure words in several languages — while the visible interface, examples and results never name or promote any company. Paste one link or a full SMS or chat message, and the tool analyses the address structure and the message wording, gives a 0–100 risk score with a category breakdown, explains every warning sign in plain English, and ends with clear steps for what to do now.

## Why this tool exists

Scam messages imitate banks, wallets, shops, delivery services and government departments. They promise prizes, threaten to block accounts, demand secrecy, or ask for a PIN, password or one-time code. The trusted name in the message proves nothing — the real website address is what matters, and most people have never been shown how to read it. Link Checker makes that judgement before any click happens, and teaches the signs along the way.

## Features

- Check one suspicious link, or extract and check every link inside a full message
- Traffic-light verdict (safe / caution / danger) with an animated 0–100 risk score
- Category breakdown bars: Domain, Imitation, Link structure and Message clues, plus a confidence note and "What to do now" steps
- Registered-domain extraction with two-part suffix handling (for example com.pk, co.uk), so a trusted name parked in a subdomain of an unrelated domain is caught
- Imitation detection: trusted names in the domain or path, near-miss spellings (typosquatting by edit distance), digit look-alike swaps, and trusted names padded with lure words — result text stays generic and never names or promotes any company
- Homograph defence: punycode decoding and display, mixed-alphabet hostnames and confusable characters
- Address tricks: raw IPv4/IPv6 hosts, decimal/octal/hex encoded IP hosts, private and local network addresses, percent-encoded and double-encoded text, backslashes, hidden whitespace, fragment hiding, @ symbol tricks, embedded credentials and unusual ports
- Hidden destinations: expanded URL-shortener list, free-hosting and dynamic-DNS detection (risk rises when combined with lure wording), and redirect parameters pointing to a different website
- Lure analysis in the domain, path and query, plus fields that ask for passwords, PINs, one-time codes or card details
- Dangerous link types (script, data, file and app-intent schemes) flagged as instant danger, and downloadable app/program/archive files including double extensions
- Domain-shape heuristics: suspicious endings, padded subdomains, hyphen and digit counts, and random-looking names judged by entropy, vowel ratio and letter/digit mixing
- Message-context analysis: urgency, prize promises, account-blocked threats, secrecy demands, code requests and payment requests in the wording around the link
- Safe, scam-like and full-message examples using only generic fictional addresses
- Copyable family warning and share text in English
- Recent-check history stored only in the user's own browser; every visitor sees only their own checks
- Education section and FAQ explaining scam signs and what to do when unsure
- Mobile-first responsive design that also works fully offline inside the Android app

## How it works

The tool never opens or fetches the suspicious link. It parses the URL text in the browser and runs dozens of structural and heuristic checks across the domain, imitation patterns, link structure and message wording. Each sign adds weighted risk points; the final score combines the domain, imitation, link-structure and message-clue categories and is shown with the exact reasons, so the user learns what to look for next time. HTTPS is deliberately only a small signal: scam websites usually have it too, and a plain HTTP link is not treated as a scam on that basis alone. There are no external requests, trackers, fonts or libraries.

## Privacy

Nothing leaves the browser. The pasted link or message is not sent to any server, and the link itself is never opened. Recent checks are stored only in local browser storage on the user's own device and can be cleared at any time.

## Tech stack

- HTML5 for semantic structure
- CSS3 for the responsive, mobile-first interface
- Vanilla JavaScript for URL parsing, heuristic scoring, message analysis and history
- GitHub Pages for the free live demo
- The same offline files are packaged as assets in the Android APK

## Run locally

Download this repository as a ZIP, extract it, and open `index.html` in a browser, or serve the folder:

```bash
cd link-checker
python3 -m http.server 8000
# then open http://localhost:8000
```

## Limitations

Link Checker gives structural guidance, not a guarantee. It judges the address and message wording, so a brand-new scam site may still look clean, and a genuine link may occasionally receive a caution warning. It cannot confirm who sent a message or what a website contains, because checking that would mean opening the suspicious link. Never share a PIN, password or one-time code, and if money or an account is involved, contact the bank or company yourself through its official app or official phone number.

## Roadmap

- [ ] Larger internal imitation-pattern and official-domain dataset
- [ ] Shareable safety guides for families and students
- [ ] Optional on-device screenshot-free message pattern learning from user reports

## Author

**Abdul Hanan** — Computer Science student interested in Android development, AI tools, SEO and online safety.

## License

MIT License.
