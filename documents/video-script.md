# Product films: script

Four films, one per showcase product, each **3:00**: **Acxelin QReadiness**, **Acxelin QGuard**, **Acxelin QCertificate** and **Acxelin QIPVPN**. Each stands on its own as a short user story, combining widescreen cinematic story scenes with live footage of the current product consoles. They share one structure, one opening line, one look and one piece of music, so together they read as a family.

## The shared frame

| Time | Part | What it does |
|---|---|---|
| 0:00–0:13 | Hook | The same opening line in all four films over a cinematic establishing scene: recorded today, opened later |
| 0:13–0:37 | Story & problem | A real team's situation — a Monday board question, an unrewritable server, private fleet keys, two offices and a traveller |
| 0:37–0:49 | Meet the product | What it is and who it is for, transitioning straight into the real product |
| 0:49–2:36 | The product at work | Live footage of the current console (and desktop app / live terminals), intercut with breathers and a story resolution |
| 2:36–2:50 | Trust | Runs on your machines, nothing sent to Acxelin Quantum, NIST standards, one honest limit |
| 2:50–3:00 | Close | Product name, a short signature line, the Acxelin Quantum logo, acxelinquantum.com |

## Voice and tone

- **Sound:** warm, assured storytelling — modern keynote documentary rather than an advert. Short sentences, room to breathe.
- **Pace:** about 75–90 words a minute across each 3-minute film (roughly 220–265 words per film), leaving breathers for the music and the product.
- **Words:** plain words only in the voice-over. Technical terms (`ML-KEM`, `ML-DSA`, `FIPS 203`, `FIPS 204`, `CycloneDX`, `EST`, `ACME`, `OpenVPN`) appear on screen, never in the voice.
- **Speaker:** one voice for all four films (ElevenLabs George).
- **Signature lines:**
  - QReadiness: "Know where you stand."
  - QGuard: "Protect what you can't rewrite."
  - QCertificate: "Own every certificate you trust."
  - QIPVPN: "Private today. Private later."

## Demo data

Everything shown is a fictional company, **Acme**, on reserved `.example` names (RFC 2606):
- QReadiness scans the example project `payments-api` and grades Acme's test hosts.
- QGuard upgrades a local server in place and protects `shop.acme.example` and `intranet.acme.example`.
- QCertificate creates Acme Corp Root CA, issues `shop.acme.example` and `acme-partner`, creates enrolment credentials and revokes a partner live.
- QIPVPN joins `Headquarters` and `Branch office`, invites `alice`, connects the desktop app and revokes the laptop live.

No real customer, person, token or passphrase appears; passphrases show only as dots.

---

## Film 1: Acxelin QReadiness

| Time | On screen | Motion and transition | Voice-over | On-screen text | Music |
|---|---|---|---|---|---|
| 0:00–0:06 | Widescreen twilight boardroom cinema scene. Kinetic type: "Encryption has a shelf life." | Fade up from black; slow glass parallax; words ease in. | Here's something nobody prints on the label. Encryption has a shelf life. | Encryption has a shelf life. | M1 |
| 0:06–0:13 | Second line joins: "Recorded today. Opened later." Amber rule draws under "later". | Smooth drift; amber rule sweeps left to right. | Traffic recorded today can be opened later, once a quantum computer is big enough. | Recorded today. Opened later. | M1 holds |
| 0:13–0:27 | Cinema scene: Monday morning boardroom glass, amber light sweep, story headline: "When do we switch?" | Slow dolly; editorial eyebrow and headline ease in. | Monday morning, the board asks a fair question. When do we switch to quantum-safe encryption? Most teams have to start with an awkward answer: we don't know where all our cryptography is. | "When do we switch?" | M2: pulse enters |
| 0:27–0:37 | Diagram on paper: four tiles ease in — code, config, certificates, and a server tagged "last login: years ago". | Tiles stagger cleanly; gentle push onto the last server. | It lives in code, in settings, in old certificates, and in servers nobody has touched in years. | `code` · `config` · `certificates` · `servers` | M2 |
| 0:37–0:49 | Product title card, then the QReadiness console rises in on its window. | Clean cut to dark; title sets in; window rises. | Meet Acxelin QReadiness. It finds the cryptography you depend on, grades what's exposed, and ranks what to fix first. | Acxelin QReadiness · Find it. Grade it. Fix what matters first. | M3: full bed |
| 0:49–1:04 | Section card "01 · Scan". Projects: `payments-api` is chosen and **Scan** pressed; progress runs. | Card 1.6 s, cut to window; cursor moves at human speed. | Start with a repository. Pick it, press scan, and it gets to work right on your own computer. | Lower third: Console · Projects | M3 |
| 1:04–1:21 | Result leads with "things to fix now"; one finding opens to show file, line, why it matters and the fix. | Push in on the lead count, pull back and open the finding. | Moments later, one number leads: what to fix now. Open any finding for the exact file, why it matters, and how to fix it. | Things to fix now | M3 |
| 1:21–1:29 | **Breather.** The four sections of the finding scroll smoothly past. | Slow vertical pan. | *(music only)* | What we found · Why it matters · What to do | B |
| 1:29–1:46 | Section card "02 · Grade". Endpoints: three Acme test hosts are typed in and **Check** pressed; grades A, B and C appear. | Cut; typing at human speed; push onto the C grade and its plain reason. | Next, your live servers. Type their addresses and each gets a grade, A to F, with a plain reason underneath. | Lower third: Console · Endpoints | M3 |
| 1:46–2:04 | Section card "03 · Track". A finding gets an owner and a due date, status moves forward, then Overview shows riskiest services at the top. | Cut; form fills at human speed; dissolve to Overview. | Turn findings into real work. Give each fix an owner and a date, while Overview keeps the riskiest services right at the top. | Lower third: Console · Overview | M3 |
| 2:04–2:21 | Section card "04 · Share". **Download CBOM** on Endpoints; a terminal shows the first lines; dissolve to the one-page board summary. | Cut to terminal alongside, then dissolve to board summary. | When auditors or leadership call, you're ready: a standard inventory of your cryptography, and a one-page summary for the board. | `CycloneDX 1.6 CBOM` · Board summary | M3 resolves |
| 2:21–2:29 | Widescreen dawn horizon cinema scene: calm glass planes and amber light. Story headline: "A ranked plan before lunch." | Gentle parallax drift; copy eases in. | From guesswork to a clear, ranked plan — before anyone touches a single production server. | A ranked plan before lunch. | B |
| 2:29–2:40 | Dark frame; three trust lines appear one by one. | Type sets in cleanly. | It runs on your own machines. Nothing is sent to Acxelin Quantum. Every check follows NIST's post-quantum standards. | Runs on your machines · Nothing sent to Acxelin Quantum · NIST FIPS 203 (ML-KEM) · FIPS 204 (ML-DSA) | M4 |
| 2:40–2:52 | One more line on the same frame. | Hold. | One honest limit: cryptography assembled at runtime can slip past. We'd rather tell you now. | It finds what it can read. | M4 |
| 2:52–3:00 | Close: "Acxelin QReadiness", signature line, Acxelin Quantum logo, acxelinquantum.com. | Logo fades up; amber rule draws once; fade to black. | Acxelin QReadiness. Know where you stand. | Acxelin QReadiness · Know where you stand. · acxelinquantum.com | M5 |

---

## Film 2: Acxelin QGuard

| Time | On screen | Motion and transition | Voice-over | On-screen text | Music |
|---|---|---|---|---|---|
| 0:00–0:06 | Animated widescreen server-hall perspective scene with breathing amber rack lights. Kinetic type: "Encryption has a shelf life." | Fade up from black; slow dolly down the aisle. | Here's something nobody prints on the label. Encryption has a shelf life. | Encryption has a shelf life. | M1 |
| 0:06–0:13 | Second line joins: "Recorded today. Opened later." Amber rule draws under "later". | Slow push continues; amber rule sweeps across. | Connections recorded today can be opened later, once a quantum computer is big enough. | Recorded today. Opened later. | M1 holds |
| 0:13–0:27 | Animated studio cinema scene: warm amber lamp cone over dark monitors at dusk. Story headline: "Some systems can't be rewritten." | Layered parallax drift; editorial copy eases in. | Every team has them. The checkout app from a decade ago. The vendor service you can't rebuild. The server nobody dares restart on a Friday. | "Some systems can't be rewritten." | M2: pulse enters |
| 0:27–0:37 | Animated threshold cinema scene: glass edge plane filtering incoming streams — old connections stopped, quantum-safe connections passing through. | Smooth parallax and glowing stream motion. | You don't have to rewrite the software inside. You only have to upgrade the door in front of it. | Upgrade the edge, not the app. | M2 |
| 0:37–0:49 | Product title card, then diagram: QGuard slides in front of three unchanged boxes and turns outside traffic quantum-safe. | Cut to dark; title sets in; diagram eases QGuard into place. | Meet Acxelin QGuard. Software you run yourself. It upgrades the servers you have, or stands in front of them, leaving your apps untouched. | Acxelin QGuard · A product you install and run yourself. Not a service. | M3: full bed |
| 0:49–1:09 | Section card "01 · Your servers". Console **Your servers** tab: detect an existing server config, review the quantum-safe change, and apply with automatic backup and undo. | Card 1.6 s; window rises; cursor selects and applies cleanly. | Where a server can be upgraded directly, open Your servers. QGuard updates its settings in place, saves a backup, and gives you one-click undo. | Lower third: Console · Your servers | M3 |
| 1:09–1:29 | Section card "02 · Protect". **Services** tab: protect `shop.acme.example` pointing to `127.0.0.1:8080` with its certificate and key, then **Start QGuard on this computer**. | Typing at human speed; push in on "QGuard is running". | For services you can't touch, place QGuard in front. Give its address, certificate, and where it runs today, then start QGuard. | Lower third: Console · Services | M3 |
| 1:29–1:37 | **Breather.** **Overview** fills in with protected services and live post-quantum traffic. | Slow push in. | *(music only)* | Lower third: Console · Overview | B |
| 1:37–1:54 | Section card "03 · Watch". **Services** shows `intranet.acme.example` in watch mode, counting connections that would be refused once enforcing and why. | Push in on the watch-mode reason line. | Not sure who's still on old software? Start in watch mode. Everyone stays connected while QGuard counts who would be turned away. | Watch mode | M3 |
| 1:54–2:12 | Section card "04 · Enforce". **Turn on enforcement** -> badge turns "Enforcing". Split screen with live terminal: old client refused, quantum-safe client gets `200 OK`. | Split frame: console left, live terminal right. | When that list is clear, turn on enforcement. Old clients are refused at the edge. Quantum-safe ones carry straight on. | Enforcing · refused · 200 OK | M3 |
| 2:12–2:23 | Section card "05 · Check". **Check a connection**: address typed, **Check** pressed, plain-word verdict shown. | Cut; push onto the verdict. | Want proof of how any endpoint behaves? Type an address, and QGuard tells you in plain words. | Lower third: Console · Check a connection | M3 resolves |
| 2:23–2:29 | Animated widescreen server-hall cinema scene: calm amber light and flowing traces. Headline: "Same proven apps. Quantum-safe edge." | Smooth camera drift. | Same proven applications. A quantum-safe front door. | Same proven apps. Quantum-safe edge. | B |
| 2:29–2:40 | Dark frame; trust lines appear one by one. | Type sets in cleanly. | It runs on your servers, and nothing is sent to Acxelin Quantum. Key exchange and certificates follow NIST's post-quantum standards. | Runs on your servers · Nothing sent to Acxelin Quantum · NIST FIPS 203 (ML-KEM) · FIPS 204 (ML-DSA) | M4 |
| 2:40–2:52 | One more line on the same frame. | Hold. | One honest limit: browsers can't yet verify quantum-safe certificates, so public sites keep a regular one. Key exchange stays quantum-safe. | Public websites keep a public certificate. | M4 |
| 2:52–3:00 | Close: "Acxelin QGuard", signature line, Acxelin Quantum logo, acxelinquantum.com. | Logo fades up; amber rule draws once; fade to black. | Acxelin QGuard. Protect what you can't rewrite. | Acxelin QGuard · Protect what you can't rewrite. · acxelinquantum.com | M5 |

---

## Film 3: Acxelin QCertificate

| Time | On screen | Motion and transition | Voice-over | On-screen text | Music |
|---|---|---|---|---|---|
| 0:00–0:06 | Widescreen animated cryptographic vault cinema scene: warm amber orbital rings. Kinetic type: "Encryption has a shelf life." | Fade up from black; slow orbital motion; words ease in. | Here's something nobody prints on the label. Encryption has a shelf life. | Encryption has a shelf life. | M1 |
| 0:06–0:13 | Second line joins: "Recorded today. Opened later." Amber rule draws under "later". | Rings continue rotating; amber rule sweeps across. | And when quantum computers arrive, yesterday's signatures won't prove who you can trust either. | Recorded today. Opened later. | M1 holds |
| 0:13–0:27 | Animated fleet constellation cinema scene: central root pillar radiating golden trust rays to servers, partners and laptops. Headline: "Who vouches for your fleet?" | Smooth parallax and pulsing trust rays; editorial copy eases in. | Internal servers. Partner services. Laptops in the field. Every private connection starts with a certificate — and the quiet question of who owns the keys. | "Who vouches for your fleet?" | M2: pulse enters |
| 0:27–0:37 | Diagram on paper: root authority issuing server, partner and automated certificates, with a clean revocation line. | Boxes and lines draw smoothly in order. | Public authorities don't issue private quantum-safe identities. Hand-rolled scripts break the moment a partner leaves or a certificate expires. | `Root CA` · `servers` · `partners` · `revocation` | M2 |
| 0:37–0:49 | Product title card, then the QCertificate console rises in on its window. | Clean cut to dark; title sets in; window rises. | Meet Acxelin QCertificate. Your own post-quantum certificate authority — built to issue, automate, and revoke identities on your own machines. | Acxelin QCertificate · Own every certificate you trust. | M3: full bed |
| 0:49–1:07 | Section card "01 · Authority". Console creates `Acme Corp Root CA` with strong post-quantum keys; trust anchor appears ready to share. | Card 1.6 s; typing at human speed; push in on the active authority. | Start by creating your authority. One name, strong post-quantum signatures by default, and your private root is ready on your own server. | Lower third: Console · Authority | M3 |
| 1:07–1:26 | Section card "02 · Issue". **Certificates** tab: issue a server certificate for `shop.acme.example` and a partner identity for `acme-partner`. | Typing at human speed; cursor clicks Issue cleanly. | Issue a server certificate for any app or gateway, or a client identity for a trusted partner — standard files, ready in seconds. | Lower third: Console · Certificates | M3 |
| 1:26–1:34 | **Breather.** **Certificates** table displays both active quantum-safe certificates, expiry dates and actions. | Slow push onto the issued list. | *(music only)* | `ML-DSA-87` · Active certificates | B |
| 1:34–1:53 | Section card "03 · Enrol". **Enrolment** tab: mint a one-time enrolment token for automated servers and an automated renewal credential. | Cursor moves smoothly; push in on the enrolment card. | Need servers to renew themselves? Mint a single-use enrolment token or automated renewal credentials — with no shared permanent secret. | Lower third: Console · Enrolment | M3 |
| 1:53–2:15 | Section card "04 · Revoke". Split screen: console on the left, live partner API terminal on the right. Partner succeeds (`200 OK`), **Revoke** pressed, revocation list updates, partner's next call is refused. Corner marker shows real elapsed time. | Split frame; push onto the refusal and real time marker. | Partnership over? Revoke the certificate. Your revocation list updates on the spot, and the partner's next connection is turned away. | Revoked · refused · real elapsed time | M3 resolves |
| 2:15–2:24 | Animated fleet constellation cinema scene: calm trust rays linking every node back to the root. Headline: "Every key under your own roof." | Smooth drift; copy eases in. | Servers, partners, and automated renewals — every identity vouched for by an authority you actually own. | Every key under your own roof. | B |
| 2:24–2:29 | **Breather.** **Authority** tab showing the trust chain and downloadable `ca.crt`. | Calm hold. | *(music only)* | Lower third: Console · Authority | B |
| 2:29–2:40 | Dark frame; trust lines appear one by one. | Type sets in cleanly. | It runs on your own servers, and nothing is sent to Acxelin Quantum. Signatures and standard enrolment follow NIST and open standards. | Runs on your servers · Nothing sent to Acxelin Quantum · NIST FIPS 204 (ML-DSA) · RFC 7030 / RFC 8555 | M4 |
| 2:40–2:52 | One more line on the same frame. | Hold. | One honest limit: this is a private authority. Public websites still need a browser-trusted certificate alongside it. | Private trust — not a public browser CA. | M4 |
| 2:52–3:00 | Close: "Acxelin QCertificate", signature line, Acxelin Quantum logo, acxelinquantum.com. | Logo fades up; amber rule draws once; fade to black. | Acxelin QCertificate. Own every certificate you trust. | Acxelin QCertificate · Own every certificate you trust. · acxelinquantum.com | M5 |

---

## Film 4: Acxelin QIPVPN

| Time | On screen | Motion and transition | Voice-over | On-screen text | Music |
|---|---|---|---|---|---|
| 0:00–0:06 | Widescreen twilight skyline cinema scene: two cities linked by a glowing amber arc. Kinetic type: "Encryption has a shelf life." | Fade up from black; glowing packets cross the arc; words ease in. | Here's something nobody prints on the label. Encryption has a shelf life. | Encryption has a shelf life. | M1 |
| 0:06–0:13 | Second line joins: "Recorded today. Opened later." Amber rule draws under "later". | Packets keep moving; amber rule sweeps left to right. | Private tunnels recorded today can be opened later, once a quantum computer is big enough. | Recorded today. Opened later. | M1 holds |
| 0:13–0:27 | Animated transit cinema scene: dusk glass concourse, runway amber beacons, glowing laptop beacon. Headline: "Two offices. One laptop on the road." | Smooth parallax drift; editorial copy eases in. | Two offices trading payroll and source code across the public internet. A field engineer opening a laptop in an airport lounge. All of it looks locked today. | "Two offices. One laptop on the road." | M2: pulse enters |
| 0:27–0:37 | Diagram on paper: Headquarters, Branch office, and a laptop on public Wi-Fi, with a quiet observer noting "recorded today". | Boxes and observer ease in cleanly. | Anyone on the wire can record that traffic and wait. Offices and travellers need tunnels built for tomorrow, without slowing people down. | `Headquarters` · `Branch office` · `Laptop` | M2 |
| 0:37–0:49 | Product title card, then the Acxelin QIPVPN 2.2 console rises in on its window. | Cut to dark; title sets in; window rises. | Meet Acxelin QIPVPN. Your own quantum-safe virtual private network, linking your offices and your remote laptops under one console. | Acxelin QIPVPN · Private today. Private later. | M3: full bed |
| 0:49–1:11 | Section card "01 · Sites". **Sites** tab: add `Branch office`, copy the one-time join code, paste it on the branch gateway — live tunnel connects. | Card 1.6 s; typing at human speed; push onto Connected. | Link two offices without trading config files. Add the branch, copy one join code to the other gateway, and a quantum-safe tunnel comes up in seconds. | Lower third: Console · Sites | M3 |
| 1:11–1:20 | **Breather.** **Sites** shows `Headquarters` and `Branch office` both **Connected** with live quantum-safe key exchange. | Slow push onto the Connected state. | *(music only)* | Connected · `ML-KEM-1024` | B |
| 1:20–1:38 | Section card "02 · Invite". **People** tab: add `alice` and download the one-time invite file `alice.acxinvite`. | Typing at human speed; cursor clicks Download invite. | Now the engineer on the road. Add their name in People and download a single one-time invite file. | Lower third: Console · People | M3 |
| 1:38–1:59 | Section card "03 · Connect". The **Acxelin QIPVPN** desktop app opens the invite, enrols automatically, and connects with one click to **Protected**. | Window rises; cursor clicks Connect; push onto Protected. | Open that invite in the desktop app. It enrols on its own, connects in one click, and every packet leaves the laptop quantum-safe. | Lower third: Acxelin QIPVPN app | M3 |
| 1:59–2:21 | Section card "04 · Revoke". Split screen: console on the left, desktop app on the right. **Revoke** pressed for `alice`; the laptop drops to **Revoked** in real measured seconds. Corner marker shows real elapsed time. | Split frame; push onto Revoked and the real time marker. | Laptop left at the gate? Press revoke. Within seconds the tunnel drops, the device is locked out, and nothing else is disturbed. | Revoked · real elapsed time | M3 resolves |
| 2:21–2:29 | Widescreen twilight skyline cinema scene: calm amber arc connecting both cities. Headline: "Offices linked. Travellers protected." | Smooth drift; copy eases in. | Offices linked. Remote laptops protected. Lost devices cut off the moment it matters. | Offices linked. Travellers protected. | B |
| 2:29–2:40 | Dark frame; trust lines appear one by one. | Type sets in cleanly. | It runs on your own gateways, and nothing is sent to Acxelin Quantum. Both site and laptop tunnels follow NIST's post-quantum standards. | Runs on your gateways · Nothing sent to Acxelin Quantum · NIST FIPS 203 (ML-KEM) · FIPS 204 (ML-DSA) | M4 |
| 2:40–2:52 | One more line on the same frame. | Hold. | One honest limit: site gateways run on Linux. The desktop app runs on Windows, macOS, and Linux. | Site gateways run on Linux. | M4 |
| 2:52–3:00 | Close: "Acxelin QIPVPN", signature line, Acxelin Quantum logo, acxelinquantum.com. | Logo fades up; amber rule draws once; fade to black. | Acxelin QIPVPN. Private today. Private later. | Acxelin QIPVPN · Private today. Private later. · acxelinquantum.com | M5 |
