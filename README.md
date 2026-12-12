# Link Checker — Scam Link Checker Pakistan

**Scam link checker for Pakistan: check if a link is safe, spot a fake link, and understand the warning in Roman Urdu or English — without opening the suspicious link.**

## Live Demo and APK

- **Live demo:** https://abdulhanan-ai.github.io/link-checker/
- **Android APK:** Download the latest APK from [GitHub Releases](https://github.com/abdulhanan-ai/link-checker/releases)

Link Checker helps people in Pakistan check suspicious WhatsApp and SMS links before clicking. Paste one link or a full message, and the tool reads the address structure, gives a risk score, explains every warning sign, and gives clear advice in Roman Urdu or English.

## Why this tool exists

Scam messages often imitate JazzCash, Easypaisa, banks, Daraz, BISP and government departments. The message may promise a prize, threaten to block an account, or ask for a PIN or OTP. Many people cannot tell whether the website address is real or fake. Link Checker makes that decision easier before any click happens.

## Features

- Check one suspicious link or extract and check every link inside a full SMS or WhatsApp message
- Traffic-light verdict: safe, caution or danger, with an animated 0–100 risk score
- Reasons and advice in Roman Urdu and English, with a language toggle
- Pakistani brand impersonation detection for JazzCash, Easypaisa, major banks, Daraz, FBR, NADRA, BISP/Ehsaas, telecom companies and courier services
- Official-domain recognition, so a genuine brand address is treated differently from a lookalike
- Detection for shortened links, IP-address hosts, punycode, suspicious endings, lure words, @ tricks, unusual ports, free-hosting addresses and dangerous file downloads such as APK or EXE files
- Safe and scam-like examples for learning
- Copyable family warning and WhatsApp sharing text
- Recent-check history stored only in the user's browser
- Education section explaining scam signs and what to do when unsure
- Mobile-first responsive design that also works offline inside the Android app wrapper

## How it works

The tool never opens or fetches the suspicious link. It only parses the URL text in the browser and checks its structure: protocol, domain, brand names, spelling tricks, subdomains, ending, keywords, file extension and other warning signs. Each sign adds weighted risk points. The final score is shown with the exact reasons, so the user learns what to look for next time.

## Privacy

Nothing leaves the browser. The pasted link or message is not sent to a server. Recent checks are stored only in local browser storage and can be cleared at any time. The web version has no external requests, trackers, fonts or libraries.

## Tech stack

- HTML5 for semantic structure
- CSS3 for the responsive, mobile-first interface
- Vanilla JavaScript for URL parsing, scoring, bilingual results and history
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

Link Checker gives guidance, not a guarantee. It judges the structure of an address, so a brand-new scam site may still look clean, and a genuine link may occasionally receive a caution warning. It cannot confirm who sent a message. Never share a PIN, password or OTP, and if money or an account is involved, contact the bank or company yourself through its official app or official phone number.

## Roadmap

- [ ] Larger Pakistani brand and official-domain list
- [ ] Full SMS scam-pattern analysis beyond links
- [ ] Urdu script interface option
- [ ] Shareable safety guides for families and students

## Author

**Abdul Hanan** — Computer Science student interested in Android development, AI tools, SEO and online safety.

## License

MIT License.
